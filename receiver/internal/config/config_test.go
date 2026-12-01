package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequireHTTPSRejectsLookalikeLoopback(t *testing.T) {
	for _, addr := range []string{"http://localhost.evil.example", "http://127.0.0.1.nip.io:8200", "http://10.0.0.1:8200", "ftp://x"} {
		c := Config{OpenBaoAddr: addr}
		c.ApplyDefaults()
		if err := c.Validate(); err == nil {
			t.Errorf("%s should be rejected", addr)
		}
	}
	for _, addr := range []string{"https://vault.example", "http://127.0.0.1:8200", "http://[::1]:8200", "http://localhost:8200"} {
		c := Config{OpenBaoAddr: addr}
		c.ApplyDefaults()
		if err := c.Validate(); err != nil {
			t.Errorf("%s should be allowed: %v", addr, err)
		}
	}
	c := Config{OpenBaoAddr: "https://vault.example", OTLPEndpoint: "http://collector.example:4318"}
	c.ApplyDefaults()
	if err := c.Validate(); err == nil {
		t.Error("plain-http OTLP endpoint should be rejected")
	}
}

func TestLoadFileModeAndUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "c.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := Load(write(`{"openbao_addr":"https://v.example","file_mode":"0640"}`))
	if err != nil || cfg.FileMode != 0o640 {
		t.Fatalf("octal string: %v %o", err, cfg.FileMode)
	}
	if _, err := Load(write(`{"openbao_addr":"https://v.example","file_mode":600}`)); err == nil {
		t.Fatal("decimal 600 (0o1130) must be rejected")
	}
	if _, err := Load(write(`{"openbao_addr":"https://v.example","file_mode":"0644"}`)); err == nil {
		t.Fatal("world-readable mode must be rejected")
	}
	for _, mode := range []string{`"0620"`, `"0660"`, "400", "432"} {
		if _, err := Load(write(`{"openbao_addr":"https://v.example","file_mode":` + mode + `}`)); err == nil {
			t.Errorf("accepted group-writable mode %s", mode)
		}
	}
	if _, err := Load(write(`{"openbao_addr":"https://v.example","max_ttl":60}`)); err == nil {
		t.Fatal("unknown key must be rejected")
	}
}

func TestEndpointDiagnosticsOmitPrivateComponents(t *testing.T) {
	for _, raw := range []string{"https://user:private-marker@issuer.example", "https://issuer.example/?key=private-marker", "https://issuer.example/#private-marker", "https://%zz/private-marker"} {
		for _, field := range []string{"openbao_addr", "otlp_endpoint"} {
			if err := requireHTTPS(field, raw); err == nil || strings.Contains(err.Error(), "private-marker") {
				t.Errorf("%s should reject the URL without echoing its value", field)
			}
		}
	}
	if got := EndpointOrigin("https://issuer.example:8200/private-marker"); got != "https://issuer.example:8200" {
		t.Errorf("diagnostic origin = %q", got)
	}
}

func TestCredentialStoreCommand(t *testing.T) {
	valid := Config{OpenBaoAddr: "https://vault.example", CredentialStoreCommand: []string{"/opt/store", "--keychain"}}
	valid.ApplyDefaults()
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid store command rejected: %v", err)
	}
	if valid.TokenPath != "" || valid.SSHCertPath != "" || valid.PushTokenPath != "" || valid.StateDir != "/run/baobuddy" {
		t.Fatalf("unexpected defaults: %+v", valid)
	}

	for _, argv := range [][]string{nil, {}} {
		c := Config{OpenBaoAddr: "https://vault.example", TokenPath: "/srv/token", CredentialStoreCommand: argv}
		c.ApplyDefaults()
		if err := c.Validate(); err != nil || c.SSHCertPath == "" || c.PushTokenPath == "" {
			t.Errorf("unset store command %v must keep file mode: %v", argv, err)
		}
	}

	for name, tc := range map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"empty program":    {func(c *Config) { c.CredentialStoreCommand = []string{""} }, "element 0 is empty"},
		"empty argument":   {func(c *Config) { c.CredentialStoreCommand = []string{"/opt/store", ""} }, "element 1 is empty"},
		"relative program": {func(c *Config) { c.CredentialStoreCommand = []string{"store"} }, "absolute path"},
		"relative path":    {func(c *Config) { c.CredentialStoreCommand = []string{"./store"} }, "absolute path"},
		"token_path":       {func(c *Config) { c.TokenPath = "/run/baobuddy/token" }, "token_path can't be combined"},
		"ssh_cert_path":    {func(c *Config) { c.SSHCertPath = "/srv/cert" }, "ssh_cert_path can't be combined"},
		"push_token_path":  {func(c *Config) { c.PushTokenPath = "/srv/push" }, "push_token_path can't be combined"},
		"ssh_pubkey_path":  {func(c *Config) { c.SSHPubKeyPath = "/srv/key.pub" }, "ssh_pubkey_path can't be combined"},
		"file_owner_gid":   {func(c *Config) { c.FileOwnerGID = 20 }, "file_owner_gid can't be combined"},
	} {
		c := Config{OpenBaoAddr: "https://vault.example", CredentialStoreCommand: []string{"/opt/store"}}
		tc.mutate(&c)
		c.ApplyDefaults()
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %v", name, tc.want, err)
		}
	}
}

// Load must tell an explicitly set path from a default.
func TestLoadCredentialStoreCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	for body, ok := range map[string]bool{
		`{"openbao_addr":"https://v.example","credential_store_command":["/opt/store"],"file_owner_gid":0}`:           true,
		`{"openbao_addr":"https://v.example","credential_store_command":["/opt/store"],"state_dir":"/srv/bao"}`:       true,
		`{"openbao_addr":"https://v.example","credential_store_command":["/opt/store"],"token_path":"/srv/token"}`:    false,
		`{"openbao_addr":"https://v.example","credential_store_command":["/opt/store"],"state_dir":"relative/state"}`: false,
		`{"openbao_addr":"https://v.example","credential_store_command":"/opt/store"}`:                                false,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestPolicyGlobsAreRestricted(t *testing.T) {
	for _, bad := range []string{"", "*", "**", "ab*", "a*", "*-read", "ab", "item-?", "item/*", "item *", "item-*;x", "ítem-*"} {
		if err := ValidatePolicyGlob(bad); err == nil {
			t.Errorf("glob %q should be rejected", bad)
		}
	}
	for _, good := range []string{"abc*", "item-*", "item-lab.*", "exact-name", "a.b-*c*", "team:db@prod-*"} {
		if err := ValidatePolicyGlob(good); err != nil {
			t.Errorf("glob %q should be accepted: %v", good, err)
		}
	}
	c := Config{OpenBaoAddr: "https://vault.example", AllowedPolicyGlobs: []string{"item-*", "*"}}
	c.ApplyDefaults()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "allowed_policy_globs") {
		t.Errorf("a bare * in the config must be rejected, got %v", err)
	}
}

func TestPolicyGlobMatching(t *testing.T) {
	cases := []struct {
		glob, name string
		want       bool
	}{
		{"item-*", "item-foo", true},
		{"item-*", "item-", true},
		{"item-*", "item", false},
		{"item-*", "Item-foo", false},
		{"item-*", "xitem-foo", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"exact", "exact", true},
		{"exact", "exactly", false},
	}
	for _, c := range cases {
		if got := MatchPolicyGlob(c.glob, c.name); got != c.want {
			t.Errorf("MatchPolicyGlob(%q, %q) = %v, want %v", c.glob, c.name, got, c.want)
		}
	}
}

func TestPolicyAllowedUsesListAndGlobs(t *testing.T) {
	c := Config{AllowedPolicies: []string{"read"}, AllowedPolicyGlobs: []string{"item-*"}}
	for name, want := range map[string]bool{"read": true, "item-a": true, "write": false, "other-item-a": false} {
		if got := c.PolicyAllowed(name); got != want {
			t.Errorf("PolicyAllowed(%q) = %v, want %v", name, got, want)
		}
	}
	if (&Config{}).PolicyChecked() {
		t.Error("with both lists empty the check is off")
	}
	if !(&Config{AllowedPolicyGlobs: []string{"item-*"}}).PolicyChecked() {
		t.Error("globs alone turn the check on")
	}
}

func TestLoadAcceptsPolicyGlobs(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(`{"openbao_addr":"https://v.example","allowed_policy_globs":["item-*"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil || len(cfg.AllowedPolicyGlobs) != 1 {
		t.Fatalf("load: %v %v", err, cfg.AllowedPolicyGlobs)
	}
}
