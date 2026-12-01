// External store mode hands the grant to the command named by credential_store_command
// instead of writing files, for storage such as the macOS Keychain that a CGO-free binary
// can't reach. The receiver's lock still serializes commands. No grant files or install
// journal are written or read. The state directory holds one record with no secret in it:
// the stored token's digest and expiry, so an expired grant is removed even when OpenBao
// can't be reached, as in file mode.
package receiver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/northcutted/baobuddy/receiver/internal/openbao"
	"github.com/northcutted/baobuddy/receiver/internal/otel"
)

const (
	defaultStoreTimeout  = 10 * time.Second
	maxStoreOutput       = 64 * 1024
	maxStoreErrorOutput  = 4 * 1024
	storeProtocolVersion = 1
	externalRecordName   = ".external-grant.json"
	maxExternalRecord    = 4 * 1024

	expiredLocallyMessage = "Grant expired locally (OpenBao denied revoke-self) and removed local credentials."
)

// externalRecord is what the receiver remembers about the grant held by the store.
type externalRecord struct {
	TokenSHA256    string `json:"token_sha256"`
	TokenExpiresAt int64  `json:"token_expires_at"`
}

func (r *Receiver) externalRecordPath() string {
	return filepath.Join(r.Cfg.StateDir, externalRecordName)
}

// externalExpiryElapsed reports whether the recorded expiry of this token has passed. A missing,
// unreadable, or mismatched record is "no": the grant then stays until OpenBao rejects it.
func (r *Receiver) externalExpiryElapsed(token string) bool {
	file, err := os.OpenFile(r.externalRecordPath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxExternalRecord))
	var record externalRecord
	if err != nil || json.Unmarshal(raw, &record) != nil {
		return false
	}
	return record.TokenSHA256 == tokenDigest(token) && record.TokenExpiresAt > 0 && r.Now().Unix() >= record.TokenExpiresAt
}

// deleteExternal removes the grant from the store, then its record.
func (r *Receiver) deleteExternal(ctx context.Context, token string) error {
	if err := r.storeDelete(ctx, token); err != nil {
		return err
	}
	if err := os.Remove(r.externalRecordPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", externalRecordName, err)
	}
	return nil
}

type storeRequest struct {
	Version int    `json:"version"`
	Op      string `json:"op"`
}

type storePutRequest struct {
	storeRequest
	Token     string          `json:"token"`
	Artifacts []storeArtifact `json:"artifacts"`
}

// storeArtifact is Artifact on the store pipe, where expires_at is always present.
type storeArtifact struct {
	Name      string `json:"name"`
	Content   string `json:"content"`
	ExpiresAt int64  `json:"expires_at"`
}

type storeDeleteRequest struct {
	storeRequest
	Token string `json:"token"`
}

type storePutResponse struct {
	PreviousToken string `json:"previous_token"`
}

type storeGetResponse struct {
	Token     string   `json:"token"`
	Artifacts []string `json:"artifacts"`
}

func (r *Receiver) externalStore() bool {
	return len(r.Cfg.CredentialStoreCommand) > 0
}

// storePut replaces the stored grant and returns the token it replaced, if any.
func (r *Receiver) storePut(ctx context.Context, token string, artifacts []storeArtifact) (string, error) {
	var resp storePutResponse
	req := storePutRequest{storeRequest{storeProtocolVersion, "put"}, token, artifacts}
	secrets := []string{token}
	for _, a := range artifacts {
		secrets = append(secrets, a.Content)
	}
	if err := r.runStore(ctx, "put", secrets, req, &resp); err != nil {
		return "", err
	}
	return resp.PreviousToken, nil
}

// storeGet returns the stored token, or "" when nothing is stored.
func (r *Receiver) storeGet(ctx context.Context) (string, error) {
	var resp storeGetResponse
	if err := r.runStore(ctx, "get", nil, storeRequest{storeProtocolVersion, "get"}, &resp); err != nil {
		return "", err
	}
	if resp.Token != "" && !isValidToken(resp.Token) {
		return "", errors.New("credential store get failed: returned a token with an invalid OpenBao token format")
	}
	return resp.Token, nil
}

// storeDelete removes the stored grant only if it still holds this token.
func (r *Receiver) storeDelete(ctx context.Context, token string) error {
	var resp struct{}
	req := storeDeleteRequest{storeRequest{storeProtocolVersion, "delete"}, token}
	return r.runStore(ctx, "delete", []string{token}, req, &resp)
}

// runStore runs the store command once, without a shell. Secrets travel only on its stdin and
// stdout pipes. Errors never include stdout, and decoder errors are dropped because they can
// quote it. secrets are the token and credential contents in the request, if any: a stderr line
// repeating one of them is withheld, because errors reach the audit log and telemetry.
func (r *Receiver) runStore(ctx context.Context, op string, secrets []string, request, response any) error {
	fail := func(reason string) error {
		return fmt.Errorf("credential store %s failed: %s", op, reason)
	}
	input, err := json.Marshal(request)
	if err != nil {
		return fail("could not encode the request")
	}

	timeout := r.storeTimeout
	if timeout <= 0 {
		timeout = defaultStoreTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := r.Cfg.CredentialStoreCommand
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin = bytes.NewReader(append(input, '\n'))
	stderr := &cappedBuffer{limit: maxStoreErrorOutput}
	cmd.Stderr = stderr
	read, write, err := os.Pipe()
	if err != nil {
		return fail(err.Error())
	}
	defer read.Close()
	cmd.Stdout = write
	// Close our read end too, even if a detached descendant still holds stdout.
	cmd.Cancel = func() error {
		read.Close()
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	err = cmd.Start()
	write.Close()
	if err != nil {
		return fail(fmt.Sprintf("could not run the command: %v", err))
	}
	out, readErr := io.ReadAll(io.LimitReader(read, maxStoreOutput+1))
	overLimit := len(out) > maxStoreOutput
	if overLimit {
		_ = cmd.Cancel()
		cancel()
	}
	waitErr := cmd.Wait()
	// ErrWaitDelay means the command exited successfully but left stderr open.
	if errors.Is(waitErr, exec.ErrWaitDelay) {
		waitErr = nil
	}

	var reason string
	switch {
	case overLimit:
		reason = fmt.Sprintf("returned more than %d bytes", maxStoreOutput)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		reason = "timed out"
	case ctx.Err() != nil:
		reason = "was canceled"
	case waitErr != nil:
		reason = waitErr.Error()
	case readErr != nil:
		reason = "could not read the response"
	case !decodeStoreResponse(out, response):
		reason = "returned a malformed response or an unknown field"
	default:
		return nil
	}
	if line := stderr.firstLine(); line != "" && !slices.ContainsFunc(secrets, func(secret string) bool {
		return secret != "" && strings.Contains(line, secret)
	}) {
		reason += ": " + line
	}
	return fail(reason)
}

// decodeStoreResponse accepts exactly one JSON object with only the fields of response.
func decodeStoreResponse(out []byte, response any) bool {
	out = bytes.TrimSpace(out)
	if len(out) == 0 || out[0] != '{' {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	if dec.Decode(response) != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

// cappedBuffer keeps the first limit bytes written to it and discards the rest.
type cappedBuffer struct {
	limit int
	data  []byte
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p[:min(len(p), b.limit-len(b.data))]...)
	return len(p), nil
}

func (b *cappedBuffer) firstLine() string {
	line, _, _ := strings.Cut(string(b.data), "\n")
	return strings.TrimSpace(strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(line, "")))
}

// installExternal stores a verified grant. The caller holds the receiver lock.
func (r *Receiver) installExternal(ctx context.Context, token string, artifacts []Artifact, info openbao.TokenInfo) (string, error) {
	tokenExpiry := r.Now().Add(time.Duration(info.TTLSeconds) * time.Second).Unix()
	items := make([]storeArtifact, 0, len(artifacts))
	for _, a := range artifacts {
		// A credential with no expiry of its own ends with the grant, and the store is told so.
		expiry := tokenExpiry
		if a.ExpiresAt > 0 {
			expiry = min(tokenExpiry, a.ExpiresAt)
		}
		items = append(items, storeArtifact{Name: a.Name, Content: a.Content, ExpiresAt: expiry})
	}

	oldToken, err := r.storePut(ctx, token, items)
	if err != nil {
		r.emit(ctx, otel.Event{Action: "install", Outcome: "failed", Error: err.Error()})
		return "", fmt.Errorf("install did not commit: %w", err)
	}

	policies := filterDefaultPolicy(info.Policies)
	message := grantedMessage(tokenExpiry, policies)
	record, err := json.Marshal(externalRecord{tokenDigest(token), tokenExpiry})
	if err == nil {
		err = r.writePrivateAtomic(r.externalRecordPath(), string(record)+"\n")
	}
	if err != nil {
		// The new grant is already stored, so this can't fail the install.
		r.emit(ctx, otel.Event{Action: "record_expiry", Outcome: "failed", Error: err.Error()})
		message += fmt.Sprintf(". Warning: the grant's expiry could not be recorded (%v); it is removed only once OpenBao reports it invalid", err)
	}
	switch {
	case oldToken == "" || oldToken == token:
	case !isValidToken(oldToken):
		// The new grant is already stored, so this can't fail the install.
		invalid := errors.New("the credential store returned a previous token with an invalid format")
		message += r.previousRevokeFailed(ctx, invalid)
	default:
		message += r.revokePrevious(ctx, oldToken)
	}

	r.emitInstalled(ctx, info, policies)
	r.writeProm(true, info.TTLSeconds, false, false)
	return message, nil
}

// externalGrant is what inspectExternal found. secrets is the status line for it.
type externalGrant struct {
	secrets  string
	getErr   error
	cleanErr error
}

// inspectExternal checks the stored grant and deletes it only when OpenBao definitively
// rejects its token or its recorded expiry has passed. The caller holds the receiver lock.
func (r *Receiver) inspectExternal(ctx context.Context) externalGrant {
	token, err := r.storeGet(ctx)
	if err != nil {
		r.writeProm(true, 0, false, false)
		return externalGrant{secrets: fmt.Sprintf("Secrets: unknown (%v)", err), getErr: err}
	}
	if token == "" {
		r.writeProm(false, 0, false, false)
		return externalGrant{secrets: "Secrets: no grant"}
	}
	info, lookupErr := r.Client.LookupSelf(ctx, token)
	switch {
	case lookupErr == nil && info.TTLSeconds > 0:
		r.writeProm(true, info.TTLSeconds, false, false)
		return externalGrant{secrets: activeSecretsLine(info)}
	case errors.Is(lookupErr, openbao.ErrInvalidToken) || r.externalExpiryElapsed(token):
		upstream := "OpenBao confirmed token is invalid or revoked"
		if !errors.Is(lookupErr, openbao.ErrInvalidToken) {
			upstream = "recorded grant expiry elapsed (OpenBao did not confirm revocation)"
		}
		if err := r.deleteExternal(ctx, token); err != nil {
			r.writeProm(true, 0, false, false)
			return externalGrant{
				secrets:  fmt.Sprintf("Secrets: unknown (%s, but local cleanup failed: %v)", upstream, err),
				cleanErr: fmt.Errorf("upstream: %s; local cleanup failed: %w", upstream, err),
			}
		}
		r.writeProm(false, 0, false, false)
		return externalGrant{secrets: "Secrets: no grant"}
	case lookupErr == nil:
		r.writeProm(true, 0, false, false)
		return externalGrant{secrets: "Secrets: unknown (OpenBao returned ambiguous TTL 0)"}
	default:
		r.writeProm(true, 0, false, false)
		return externalGrant{secrets: fmt.Sprintf("Secrets: unknown (couldn't check with OpenBao: %v)", lookupErr)}
	}
}

// statusExternal keeps the three-line shape clients parse. A store that can't be read is
// reported on the Secrets line, without a command error, so those lines still reach them.
func (r *Receiver) statusExternal(ctx context.Context) (string, error) {
	grant := r.inspectExternal(ctx)
	return strings.Join([]string{grant.secrets, "SSH: no certificate", "Push: no token"}, "\n"), grant.cleanErr
}

// cleanupExternal leaves per-artifact expiry to the store.
func (r *Receiver) cleanupExternal(ctx context.Context) error {
	unlock, err := r.lock(ctx, nil)
	if err != nil {
		return err
	}
	defer unlock()
	grant := r.inspectExternal(ctx)
	return errors.Join(grant.getErr, grant.cleanErr)
}

// revokeExternal keeps the stored token unless OpenBao confirms it is revoked or invalid.
// The caller holds the receiver lock.
func (r *Receiver) revokeExternal(ctx context.Context) (string, error) {
	failed := func(err error) {
		r.emit(ctx, otel.Event{Action: "revoke", Outcome: "failed", Namespace: r.Cfg.Namespace, Error: err.Error()})
	}
	token, err := r.storeGet(ctx)
	if err != nil {
		failed(err)
		return "", fmt.Errorf("%w; nothing was revoked at OpenBao or deleted locally", err)
	}
	if token == "" {
		r.emit(ctx, otel.Event{Action: "revoke", Outcome: "no_grant", Namespace: r.Cfg.Namespace})
		r.writeProm(false, 0, false, false)
		return noGrantMessage, nil
	}

	upstreamNote := "revoked at OpenBao"
	done := revokedMessage
	revokeErr := r.Client.RevokeSelf(ctx, token)
	switch {
	case errors.Is(revokeErr, openbao.ErrInvalidToken):
		upstreamNote = "already invalid or revoked at OpenBao"
		revokeErr = nil
	case errors.Is(revokeErr, openbao.ErrPermissionDenied):
		// HTTP 403 can mean an ACL-denied live token or a dead one.
		info, lookupErr := r.Client.LookupSelf(ctx, token)
		switch {
		case lookupErr == nil && info.TTLSeconds > 0:
			revokeErr = fmt.Errorf("token is still active (%s left) but its policy denied auth/token/revoke-self", formatDuration(info.TTLSeconds))
		case errors.Is(lookupErr, openbao.ErrInvalidToken):
			upstreamNote = "confirmed invalid at OpenBao"
			revokeErr = nil
		case r.externalExpiryElapsed(token):
			upstreamNote = "recorded grant expiry elapsed (OpenBao denied revoke-self)"
			done = expiredLocallyMessage
			revokeErr = nil
		case lookupErr == nil:
			revokeErr = errors.New("OpenBao denied revoke-self and lookup-self returned ambiguous TTL 0")
		default:
			revokeErr = fmt.Errorf("OpenBao denied revoke-self and could not confirm the token is invalid (%v)", lookupErr)
		}
	}
	if revokeErr != nil {
		failed(revokeErr)
		return "", fmt.Errorf("the grant was NOT revoked at OpenBao (%v). The token was kept in the credential store so you can retry", revokeErr)
	}

	if err := r.deleteExternal(ctx, token); err != nil {
		failed(err)
		r.writeProm(true, 0, false, false)
		return "", fmt.Errorf("upstream: %s; local cleanup failed (%v); run revoke again to retry", upstreamNote, err)
	}
	r.emit(ctx, otel.Event{Action: "revoke", Outcome: "ok", Namespace: r.Cfg.Namespace})
	r.writeProm(false, 0, false, false)
	return done, nil
}
