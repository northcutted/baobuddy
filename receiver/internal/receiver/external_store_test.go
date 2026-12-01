package receiver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/northcutted/baobuddy/receiver/internal/config"
	"github.com/northcutted/baobuddy/receiver/internal/openbao"
	"github.com/northcutted/baobuddy/receiver/internal/otel"
)

// The test binary doubles as the store command: `<binary> external-store-helper <dir> [fault...]`.
const storeHelperArg = "external-store-helper"

const secretToken = "s.DistinctiveSecretToken42"

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == storeHelperArg {
		os.Exit(runStoreHelper(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

type helperGrant struct {
	Token     string          `json:"token"`
	Artifacts []storeArtifact `json:"artifacts"`
}

// runStoreHelper keeps the grant in <dir>/store.json and logs each request to <dir>/requests.
// A fault is "<op>=<kind>".
func runStoreHelper(dir string, faults []string) int {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil || !strings.HasSuffix(string(raw), "}\n") || strings.Count(string(raw), "\n") != 1 {
		fmt.Fprintln(os.Stderr, "request is not one JSON line")
		return 2
	}
	var req struct {
		Version   int             `json:"version"`
		Op        string          `json:"op"`
		Token     string          `json:"token"`
		Artifacts []storeArtifact `json:"artifacts"`
	}
	if err := json.Unmarshal(raw, &req); err != nil || req.Version != 1 {
		fmt.Fprintln(os.Stderr, "bad request")
		return 2
	}
	if req.Token != "" && strings.Contains(strings.Join(append(os.Args, os.Environ()...), "\n"), req.Token) {
		fmt.Fprintln(os.Stderr, "token found in argv or environment")
		return 2
	}
	log, err := os.OpenFile(filepath.Join(dir, "requests"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 2
	}
	_, err = log.Write(raw)
	if err := errors.Join(err, log.Close()); err != nil {
		return 2
	}

	var stored helperGrant
	path := filepath.Join(dir, "store.json")
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &stored); err != nil {
			return 2
		}
	}

	for _, fault := range faults {
		op, kind, _ := strings.Cut(fault, "=")
		if op != req.Op {
			continue
		}
		// Every faulty response also carries a token that must not reach an error.
		leak := `{"token":"` + secretToken + `"}`
		switch kind {
		case "exit":
			fmt.Print(leak)
			fmt.Fprint(os.Stderr, "keychain \x1b[31mis\tlocked\x07\r\nsecond line\n")
			return 3
		case "echo":
			fmt.Fprintf(os.Stderr, "cannot handle %s", raw)
			return 3
		case "longstderr":
			fmt.Fprint(os.Stderr, strings.Repeat("e", 3*maxStoreErrorOutput))
			return 3
		case "hang":
			// A child that would outlive a kill aimed at the helper alone.
			child := exec.Command("sleep", "30")
			child.Stdout = os.Stdout
			if err := child.Start(); err != nil {
				return 2
			}
			if err := os.WriteFile(filepath.Join(dir, "child.pid"), []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
				return 2
			}
			_ = child.Wait()
			return 0
		case "oversized":
			fmt.Printf(`{"token":"%s%s"}`, secretToken, strings.Repeat("a", maxStoreOutput))
			return 0
		case "malformed":
			fmt.Print(`{"token":"` + secretToken)
			return 0
		case "unknown":
			fmt.Printf(`{"%s":1}`, secretToken)
			return 0
		case "wrongtype":
			fmt.Print(`{"token":4242424242,"previous_token":4242424242}`)
			return 0
		case "trailing":
			fmt.Print(`{} ` + leak)
			return 0
		case "null":
			fmt.Print("null")
			return 0
		case "empty":
			return 0
		case "badtoken":
			field := map[string]string{"get": "token", "put": "previous_token"}[req.Op]
			fmt.Printf(`{"%s":"%s with space"}`, field, secretToken)
			return 0
		}
	}

	var response any = struct{}{}
	save := false
	switch req.Op {
	case "put":
		response = storePutResponse{PreviousToken: stored.Token}
		stored, save = helperGrant{req.Token, req.Artifacts}, true
	case "get":
		names := []string{}
		for _, a := range stored.Artifacts {
			names = append(names, a.Name)
		}
		response = storeGetResponse{Token: stored.Token, Artifacts: names}
	case "delete":
		if stored.Token == req.Token {
			stored, save = helperGrant{}, true
		}
	default:
		return 2
	}
	if save {
		data, err := json.Marshal(stored)
		if err != nil || os.WriteFile(path, data, 0o600) != nil {
			return 2
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(response); err != nil {
		return 2
	}
	return 0
}

type externalFixture struct {
	*Receiver
	t    *testing.T
	fake *deniedRevokeOpenBao
	dir  string
}

func newExternalReceiver(t *testing.T) externalFixture {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A race-built helper otherwise sleeps for a second each time it exits.
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	dir := t.TempDir()
	fake := &deniedRevokeOpenBao{fakeOpenBao: fakeOpenBao{tokens: map[string]openbao.TokenInfo{
		secretToken: goodToken(),
		"s.next":    goodToken(),
	}}}
	r, _ := newTestReceiver(t, fake, func(c *config.Config) {
		c.CredentialStoreCommand = []string{exe, storeHelperArg, dir}
	})
	if err := r.Cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	return externalFixture{r, t, fake, dir}
}

func (f externalFixture) fault(faults ...string) {
	f.Cfg.CredentialStoreCommand = append(f.Cfg.CredentialStoreCommand[:3:3], faults...)
}

func (f externalFixture) install(payload string) string {
	f.t.Helper()
	msg, err := f.Install(context.Background(), strings.NewReader(payload))
	if err != nil {
		f.t.Fatalf("install: %v", err)
	}
	return msg
}

func (f externalFixture) stored() helperGrant {
	f.t.Helper()
	var grant helperGrant
	data, err := os.ReadFile(filepath.Join(f.dir, "store.json"))
	if errors.Is(err, os.ErrNotExist) {
		return grant
	}
	if err == nil {
		err = json.Unmarshal(data, &grant)
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return grant
}

// requests returns the logged request lines and forgets them.
func (f externalFixture) requests() []string {
	f.t.Helper()
	path := filepath.Join(f.dir, "requests")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		f.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func (f externalFixture) assertOnlyLock() {
	f.t.Helper()
	f.assertStateDir(lockFileName)
}

// assertStateDir checks that the state dir holds exactly these names, which carry no secret.
func (f externalFixture) assertStateDir(want ...string) {
	f.t.Helper()
	entries, err := os.ReadDir(f.Cfg.StateDir)
	if err != nil {
		f.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, want) {
		f.t.Fatalf("state dir holds %v, want %v", names, want)
	}
}

func assertNoSecret(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(text, secretToken) || strings.Contains(text, "4242424242") {
			t.Fatalf("secret leaked: %q", text)
		}
	}
}

const noExternalGrant = "Secrets: no grant\nSSH: no certificate\nPush: no token"

func externalStatus(secrets string) string {
	return secrets + "\nSSH: no certificate\nPush: no token"
}

func TestExternalInstallStatusRevoke(t *testing.T) {
	f := newExternalReceiver(t)
	info := goodToken()
	info.Policies = []string{"default", "read"}
	info.Meta = map[string]string{"by": "alice", "via": "mac", "why": "CHG-100"}
	f.fake.tokens[secretToken] = info
	logs := t.TempDir()
	audit, metrics := filepath.Join(logs, "audit.jsonl"), filepath.Join(logs, "baobuddy.prom")
	f.Exporter = otel.NewExporter("", nil, "test", audit, metrics)
	assertMetric := func(want string) {
		t.Helper()
		data, err := os.ReadFile(metrics)
		if err != nil || !strings.Contains(string(data), "baobuddy_receiver_grant_active "+want+"\n") {
			t.Fatalf("metrics: %s %v", data, err)
		}
	}

	msg := f.install(`{"version":2,"token":"` + secretToken + `","artifacts":[` +
		`{"name":"clamped","content":"one","expires_at":1900000000},` +
		`{"name":"earlier","content":"two","expires_at":1800000060},` +
		`{"name":"forever","content":"three"}]}`)
	if msg != "Granted until 2027-01-15T08:10:00Z (read)" {
		t.Fatalf("message: %q", msg)
	}
	wantPut := `{"version":1,"op":"put","token":"` + secretToken + `","artifacts":[` +
		`{"name":"clamped","content":"one","expires_at":1800000600},` +
		`{"name":"earlier","content":"two","expires_at":1800000060},` +
		`{"name":"forever","content":"three","expires_at":1800000600}]}`
	if got := f.requests(); !slices.Equal(got, []string{wantPut}) {
		t.Fatalf("put requests: %q", got)
	}
	assertMetric("1")
	f.assertStateDir(externalRecordName, lockFileName)

	status, err := f.Status(context.Background())
	if err != nil || status != externalStatus("Secrets: active (10m left; read) — CHG-100") {
		t.Fatalf("status: %q %v", status, err)
	}
	if got := f.requests(); !slices.Equal(got, []string{`{"version":1,"op":"get"}`}) {
		t.Fatalf("get requests: %q", got)
	}

	revoked, err := f.Revoke(context.Background())
	if err != nil || revoked != revokedMessage {
		t.Fatalf("revoke: %q %v", revoked, err)
	}
	wantRevoke := []string{`{"version":1,"op":"get"}`, `{"version":1,"op":"delete","token":"` + secretToken + `"}`}
	if got := f.requests(); !slices.Equal(got, wantRevoke) {
		t.Fatalf("revoke requests: %q", got)
	}
	if f.stored().Token != "" || !slices.Equal(f.fake.revoked, []string{secretToken}) {
		t.Fatalf("grant not removed: %+v %v", f.stored(), f.fake.revoked)
	}
	assertMetric("0")

	if again, err := f.Revoke(context.Background()); err != nil || again != noGrantMessage {
		t.Fatalf("second revoke: %q %v", again, err)
	}
	if status, err := f.Status(context.Background()); err != nil || status != noExternalGrant {
		t.Fatalf("status: %q %v", status, err)
	}
	f.assertOnlyLock()

	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, string(data), msg, status, revoked)
	for _, want := range []string{`"action":"install"`, `"actor":"alice"`, `"action":"revoke"`, `"outcome":"no_grant"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
}

func TestExternalInstallLegacyPayload(t *testing.T) {
	f := newExternalReceiver(t)
	f.install(secretToken + "\n\n\n")
	want := `{"version":1,"op":"put","token":"` + secretToken + `","artifacts":[]}`
	if got := f.requests(); !slices.Equal(got, []string{want}) {
		t.Fatalf("requests: %q", got)
	}
}

func TestExternalInstallRefusesSSHAndPush(t *testing.T) {
	const want = "this receiver keeps credentials in an external store and accepts a token and extension credentials only"
	const push = "1900000000 ghs_pushtoken"
	for name, payload := range map[string]string{
		"legacy ssh":  secretToken + "\n" + testSSHCert + "\n\n",
		"legacy push": secretToken + "\n\n" + push + "\n",
		"json ssh":    `{"version":2,"token":"` + secretToken + `","ssh_cert":"` + testSSHCert + `"}`,
		"json push":   `{"version":2,"token":"` + secretToken + `","push_token":"` + push + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newExternalReceiver(t)
			_, err := f.Install(context.Background(), strings.NewReader(payload))
			if err == nil || err.Error() != want {
				t.Fatalf("error: %v", err)
			}
			if got := f.requests(); got != nil {
				t.Fatalf("store was called: %q", got)
			}
			assertPathAbsent(t, filepath.Join(f.Cfg.StateDir, lockFileName))
		})
	}
}

func TestExternalInstallAppliesTokenRules(t *testing.T) {
	f := newExternalReceiver(t)
	info := goodToken()
	info.Renewable = true
	f.fake.tokens[secretToken] = info
	if _, err := f.Install(context.Background(), strings.NewReader(secretToken+"\n\n\n")); err == nil || !strings.Contains(err.Error(), "must not be renewable") {
		t.Fatalf("error: %v", err)
	}
	if got := f.requests(); got != nil {
		t.Fatalf("store was called: %q", got)
	}
}

func TestExternalPutFailure(t *testing.T) {
	f := newExternalReceiver(t)
	f.fault("put=exit")
	_, err := f.Install(context.Background(), strings.NewReader(secretToken+"\n\n\n"))
	if err == nil || !strings.HasPrefix(err.Error(), "install did not commit: credential store put failed: exit status 3") {
		t.Fatalf("error: %v", err)
	}
	assertNoSecret(t, err.Error())
	f.assertOnlyLock()
	if len(f.fake.revoked) != 0 {
		t.Fatalf("revoked %v", f.fake.revoked)
	}
}

type failingRevokeOpenBao struct{ OpenBaoClient }

func (failingRevokeOpenBao) RevokeSelf(context.Context, string) error {
	return errors.New("connection refused")
}

func TestExternalInstallRevokesPreviousToken(t *testing.T) {
	f := newExternalReceiver(t)
	f.install(secretToken + "\n\n\n")
	if msg := f.install(secretToken + "\n\n\n"); strings.Contains(msg, "Warning") || len(f.fake.revoked) != 0 {
		t.Fatalf("reinstalling the same token revoked it: %q %v", msg, f.fake.revoked)
	}
	if msg := f.install("s.next\n\n\n"); strings.Contains(msg, "Warning") {
		t.Fatalf("message: %q", msg)
	}
	if !slices.Equal(f.fake.revoked, []string{secretToken}) {
		t.Fatalf("revoked: %v", f.fake.revoked)
	}

	f.fake.tokens[secretToken] = goodToken()
	f.Client = failingRevokeOpenBao{f.fake}
	msg := f.install(secretToken + "\n\n\n")
	if !strings.HasPrefix(msg, "Granted until ") || !strings.Contains(msg, "Warning: the previous grant could not be revoked at OpenBao (connection refused)") {
		t.Fatalf("message: %q", msg)
	}
	if f.stored().Token != secretToken {
		t.Fatal("new grant was not stored")
	}
}

func TestExternalInstallWithUnusablePreviousTokenWarns(t *testing.T) {
	f := newExternalReceiver(t)
	f.fault("put=badtoken")
	msg := f.install("s.next\n\n\n")
	if !strings.Contains(msg, "Warning: the previous grant could not be revoked") || len(f.fake.revoked) != 0 {
		t.Fatalf("message: %q, revoked %v", msg, f.fake.revoked)
	}
	assertNoSecret(t, msg)
}

func TestExternalStatus(t *testing.T) {
	f := newExternalReceiver(t)
	f.install(secretToken + "\n\n\n")
	check := func(secrets string) {
		t.Helper()
		status, err := f.Status(context.Background())
		if err != nil {
			t.Fatalf("status: %v", err)
		}
		lines := strings.Split(status, "\n")
		if len(lines) != 3 || !strings.HasPrefix(lines[0], secrets) || lines[1] != "SSH: no certificate" || lines[2] != "Push: no token" {
			t.Fatalf("status: %q", status)
		}
		assertNoSecret(t, status)
	}

	f.fake.denyLookup = true
	check("Secrets: unknown (couldn't check with OpenBao: ")
	f.fake.denyLookup = false

	ambiguous := goodToken()
	ambiguous.TTLSeconds = 0
	f.fake.tokens[secretToken] = ambiguous
	check("Secrets: unknown (OpenBao returned ambiguous TTL 0)")

	f.fault("get=exit")
	check("Secrets: unknown (credential store get failed: exit status 3: ")
	f.fault()
	if f.stored().Token != secretToken {
		t.Fatal("status deleted an unconfirmed grant")
	}

	delete(f.fake.tokens, secretToken)
	f.fault("delete=exit")
	status, err := f.Status(context.Background())
	if err == nil || !strings.HasPrefix(status, "Secrets: unknown (OpenBao confirmed token is invalid or revoked, but local cleanup failed: ") ||
		!strings.HasSuffix(status, "\nSSH: no certificate\nPush: no token") {
		t.Fatalf("status: %q %v", status, err)
	}
	assertNoSecret(t, status, err.Error())

	f.fault()
	f.requests()
	check("Secrets: no grant")
	if got := f.requests(); len(got) != 2 || !strings.Contains(got[1], `"op":"delete"`) || f.stored().Token != "" {
		t.Fatalf("invalid token was not deleted: %q", got)
	}
	check("Secrets: no grant")
	f.assertOnlyLock()
}

// An expired grant goes even when OpenBao can't confirm it, as in file mode.
func TestExternalRemovesGrantAfterRecordedExpiry(t *testing.T) {
	for _, command := range []string{"status", "cleanup", "revoke"} {
		t.Run(command, func(t *testing.T) {
			f := newExternalReceiver(t)
			f.install(`{"version":2,"token":"` + secretToken + `","artifacts":[{"name":"db","content":"hunter2-credential"}]}`)
			installed := f.Now()
			if got := f.stored().Artifacts; len(got) != 1 || got[0].ExpiresAt != installed.Unix()+int64(goodToken().TTLSeconds) {
				t.Fatalf("a credential with no expiry must end with the grant: %+v", got)
			}
			raw, err := os.ReadFile(filepath.Join(f.Cfg.StateDir, externalRecordName))
			if err != nil || strings.Contains(string(raw), secretToken) || !strings.Contains(string(raw), tokenDigest(secretToken)) {
				t.Fatalf("record: %q %v", raw, err)
			}

			// OpenBao can't be asked, or answers 403. Before the expiry the grant stays.
			f.fake.denyLookup, f.fake.denyRevoke = true, true
			run := func() (string, error) {
				switch command {
				case "status":
					return f.Status(context.Background())
				case "cleanup":
					return "", f.Cleanup(context.Background())
				default:
					return f.Revoke(context.Background())
				}
			}
			if _, err := run(); (err != nil) != (command == "revoke") || f.stored().Token != secretToken {
				t.Fatalf("%s before expiry: %v, stored %+v", command, err, f.stored())
			}

			f.Now = func() time.Time { return installed.Add(time.Duration(goodToken().TTLSeconds) * time.Second) }
			out, err := run()
			if err != nil || f.stored().Token != "" {
				t.Fatalf("%s after expiry: %q %v, stored %+v", command, out, err, f.stored())
			}
			if want := map[string]string{"status": noExternalGrant, "revoke": expiredLocallyMessage}[command]; out != want {
				t.Fatalf("%s after expiry: %q", command, out)
			}
			f.assertOnlyLock()
		})
	}
}

// A record for another token, or one that can't be read, never removes a grant.
func TestExternalExpiryRecordMustMatch(t *testing.T) {
	f := newExternalReceiver(t)
	f.install(secretToken + "\n\n\n")
	path := filepath.Join(f.Cfg.StateDir, externalRecordName)
	f.Now = func() time.Time { return time.Unix(1_900_000_000, 0) }
	f.fake.denyLookup = true
	for _, record := range []string{`{"token_sha256":"` + tokenDigest("s.next") + `","token_expires_at":1}`, "not json", ""} {
		if err := os.WriteFile(path, []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		if status, err := f.Status(context.Background()); err != nil || !strings.HasPrefix(status, "Secrets: unknown (couldn't check with OpenBao: ") || f.stored().Token != secretToken {
			t.Fatalf("record %q: %q %v", record, status, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Status(context.Background()); err != nil || f.stored().Token != secretToken {
		t.Fatalf("no record: %v", err)
	}
}

// The error reaches the audit log, so a store that repeats a credential on stderr is not quoted.
func TestExternalPutErrorWithholdsCredentialContent(t *testing.T) {
	f := newExternalReceiver(t)
	f.fault("put=echo")
	_, err := f.Install(context.Background(), strings.NewReader(
		`{"version":2,"token":"s.next","artifacts":[{"name":"db","content":"hunter2-credential"}]}`))
	if err == nil || strings.Contains(err.Error(), "hunter2-credential") || strings.Contains(err.Error(), "cannot handle") {
		t.Fatalf("install: %v", err)
	}
	f.assertOnlyLock()
}

func TestExternalRevokeKeepsUnconfirmedToken(t *testing.T) {
	f := newExternalReceiver(t)
	f.install(secretToken + "\n\n\n")
	keeps := func(reason string) {
		t.Helper()
		f.requests()
		_, err := f.Revoke(context.Background())
		if err == nil || !strings.Contains(err.Error(), "NOT revoked") || !strings.Contains(err.Error(), reason) {
			t.Fatalf("revoke: %v", err)
		}
		assertNoSecret(t, err.Error())
		if got := f.requests(); len(got) != 1 || f.stored().Token != secretToken {
			t.Fatalf("token not kept: %q", got)
		}
	}

	f.fake.denyRevoke = true
	keeps("token is still active")
	f.fake.denyLookup = true
	keeps("could not confirm")
	f.fake.denyRevoke, f.fake.denyLookup = false, false
	f.Client = failingRevokeOpenBao{f.fake}
	keeps("connection refused")
	f.Client = f.fake

	f.fault("get=exit")
	if _, err := f.Revoke(context.Background()); err == nil || !strings.Contains(err.Error(), "nothing was revoked") {
		t.Fatalf("revoke with a failing get: %v", err)
	}
	if len(f.fake.revoked) != 0 {
		t.Fatalf("revoked: %v", f.fake.revoked)
	}

	// A confirmed revoke whose delete fails keeps the token; the retry removes it.
	f.fault("delete=exit")
	_, err := f.Revoke(context.Background())
	if err == nil || !strings.Contains(err.Error(), "upstream: revoked at OpenBao; local cleanup failed") {
		t.Fatalf("revoke with a failing delete: %v", err)
	}
	assertNoSecret(t, err.Error())
	f.fault()
	f.fake.denyRevoke = true // a dead token answers revoke-self with 403
	if msg, err := f.Revoke(context.Background()); err != nil || msg != revokedMessage || f.stored().Token != "" {
		t.Fatalf("retry: %q %v", msg, err)
	}
}

func TestExternalCleanup(t *testing.T) {
	f := newExternalReceiver(t)
	if err := f.Cleanup(context.Background()); err != nil {
		t.Fatalf("cleanup without a grant: %v", err)
	}
	f.install(secretToken + "\n\n\n")
	for _, denyLookup := range []bool{false, true} {
		f.fake.denyLookup = denyLookup
		f.requests()
		if err := f.Cleanup(context.Background()); err != nil {
			t.Fatalf("cleanup: %v", err)
		}
		if got := f.requests(); len(got) != 1 || f.stored().Token != secretToken {
			t.Fatalf("cleanup changed the store: %q", got)
		}
	}
	f.fake.denyLookup = false
	delete(f.fake.tokens, secretToken)
	for _, op := range []string{"get", "delete"} {
		f.fault(op + "=exit")
		err := f.Cleanup(context.Background())
		if err == nil || !strings.Contains(err.Error(), "credential store "+op+" failed") {
			t.Fatalf("cleanup: %v", err)
		}
		assertNoSecret(t, err.Error())
	}
	f.fault()
	if err := f.Cleanup(context.Background()); err != nil || f.stored().Token != "" {
		t.Fatalf("cleanup: %v, stored %+v", err, f.stored())
	}
	f.assertOnlyLock()
}

func TestExternalModeIgnoresInstallJournal(t *testing.T) {
	f := newExternalReceiver(t)
	journal := filepath.Join(f.Cfg.StateDir, installPending)
	if err := os.WriteFile(journal, []byte("not a journal"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.install(secretToken + "\n\n\n")
	if status, err := f.Status(context.Background()); err != nil || !strings.HasPrefix(status, "Secrets: active") {
		t.Fatalf("status: %q %v", status, err)
	}
	if data, err := os.ReadFile(journal); err != nil || string(data) != "not a journal" {
		t.Fatalf("journal changed: %q %v", data, err)
	}
}

func TestExternalDoctor(t *testing.T) {
	f := newExternalReceiver(t)
	f.install(secretToken + "\n\n\n")
	f.requests()
	if err := os.Chmod(f.Cfg.StateDir, 0o750); err != nil {
		t.Fatal(err)
	}
	report, err := f.Doctor(context.Background())
	if err != nil || !strings.Contains(report, "Credential store: "+f.Cfg.CredentialStoreCommand[0]+" (external command)") || strings.Contains(report, "File mode:") {
		t.Fatalf("doctor: %q %v", report, err)
	}
	if got := f.requests(); !slices.Equal(got, []string{`{"version":1,"op":"get"}`}) {
		t.Fatalf("requests: %q", got)
	}
	assertNoSecret(t, report)

	f.fault("get=exit")
	_, err = f.Doctor(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Problems:\n  - credential store get failed: exit status 3") {
		t.Fatalf("doctor: %v", err)
	}
	assertNoSecret(t, err.Error())

	f.Cfg.CredentialStoreCommand = []string{filepath.Join(f.dir, "missing")}
	if _, err = f.Doctor(context.Background()); err == nil || !strings.Contains(err.Error(), "could not run the command") {
		t.Fatalf("doctor: %v", err)
	}
}

func TestExternalStoreFailures(t *testing.T) {
	for kind, want := range map[string]string{
		"exit":       "exit status 3: keychain [31mislocked",
		"oversized":  "returned more than 65536 bytes",
		"malformed":  "malformed response or an unknown field",
		"unknown":    "malformed response or an unknown field",
		"wrongtype":  "malformed response or an unknown field",
		"trailing":   "malformed response or an unknown field",
		"null":       "malformed response or an unknown field",
		"empty":      "malformed response or an unknown field",
		"badtoken":   "invalid OpenBao token format",
		"longstderr": strings.Repeat("e", maxStoreErrorOutput),
	} {
		t.Run(kind, func(t *testing.T) {
			f := newExternalReceiver(t)
			f.fault("get=" + kind)
			token, err := f.storeGet(context.Background())
			if token != "" || err == nil || !strings.HasPrefix(err.Error(), "credential store get failed: ") || !strings.Contains(err.Error(), want) {
				t.Fatalf("get: %v", err)
			}
			assertNoSecret(t, err.Error())
			if strings.Contains(err.Error(), "second line") || strings.ContainsAny(err.Error(), "\x1b\x07\t\r\n") || len(err.Error()) > maxStoreErrorOutput+100 {
				t.Fatalf("stderr not trimmed: %q", err)
			}
		})
	}
}

func TestExternalStoreStderrRepeatingTheTokenIsWithheld(t *testing.T) {
	f := newExternalReceiver(t)
	f.fault("put=echo", "delete=echo")
	_, putErr := f.storePut(context.Background(), secretToken, nil)
	for _, err := range []error{putErr, f.storeDelete(context.Background(), secretToken)} {
		if err == nil || !strings.HasSuffix(err.Error(), "failed: exit status 3") {
			t.Fatalf("error: %v", err)
		}
		assertNoSecret(t, err.Error())
	}
}

func TestExternalStoreTimeoutKillsProcessGroup(t *testing.T) {
	for _, bound := range []string{"store timeout", "caller context"} {
		t.Run(bound, func(t *testing.T) {
			f := newExternalReceiver(t)
			f.fault("get=hang")
			// Long enough for a race-built helper to start its child on a busy machine.
			const limit = 3 * time.Second
			ctx := context.Background()
			if bound == "store timeout" {
				f.storeTimeout = limit
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, limit)
				defer cancel()
			}
			start := time.Now()
			_, err := f.storeGet(ctx)
			if err == nil || err.Error() != "credential store get failed: timed out" {
				t.Fatalf("get: %v", err)
			}
			if elapsed := time.Since(start); elapsed > limit+5*time.Second {
				t.Fatalf("timed out after %s", elapsed)
			}
			data, err := os.ReadFile(filepath.Join(f.dir, "child.pid"))
			if err != nil {
				t.Fatal(err)
			}
			pid, err := strconv.Atoi(string(data))
			if err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(5 * time.Second); !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH); {
				if time.Now().After(deadline) {
					t.Fatalf("store command's child %d survived the timeout", pid)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}
