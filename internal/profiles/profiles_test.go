package profiles

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const valid = `{
  "version": 1,
  "server": {"interface": "wg0", "address": "10.8.0.1", "network": "10.8.0.0/24", "endpoint": "vpn.example:51820"},
  "reserved": ["10.8.0.2/32", "10.8.0.10"],
  "profiles": [
    {"name": "home", "range": "10.8.0.64/26", "allowedIPs": ["192.168.10.0/24"], "dns": ["192.168.10.53"], "mtu": 1280},
    {"name": "guest", "range": "10.8.0.192/26", "allowedIPs": ["192.168.10.61"]}
  ]
}`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Profiles) != 2 || cfg.Profiles[0].Name != "home" {
		t.Fatalf("profiles: %+v", cfg.Profiles)
	}
	if got := cfg.Profiles[1].AllowedIPs[0].String(); got != "192.168.10.61/32" {
		t.Errorf("bare address not turned into /32: %s", got)
	}
	if _, ok := cfg.Profile("guest"); !ok {
		t.Error("Profile(guest) not found")
	}
}

func TestSampleFile(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "testdata", "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range cfg.Profiles {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "owner,home" {
		t.Errorf("profiles: %v", names)
	}
	if _, err := Load(filepath.Join("..", "..", "testdata", "profiles-guest.json")); err != nil {
		t.Errorf("profiles-guest.json: %v", err)
	}
}

func TestLoadMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nope.json")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("want error naming %s, got %v", path, err)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name, data, want string
	}{
		{"cut off", valid[:120], "byte"},
		{"syntax", `{"version": 1,,}`, "byte"},
		{"unknown field", strings.Replace(valid, `"version": 1,`, `"version": 1, "extra": true,`, 1), "extra"},
		{"version", strings.Replace(valid, `"version": 1`, `"version": 2`, 1), "version 2"},
		{"overlap", strings.Replace(valid, "10.8.0.192/26", "10.8.0.96/27", 1), "home"},
		{"contains server", strings.Replace(valid, "10.8.0.64/26", "10.8.0.0/26", 1), "server address"},
		{"contains reserved", strings.Replace(valid, "10.8.0.64/26", "10.8.0.8/29", 1), "10.8.0.10"},
		{"outside network", strings.Replace(valid, "10.8.0.64/26", "10.9.0.0/26", 1), "outside"},
		{"wider than network", strings.Replace(valid, "10.8.0.64/26", "10.8.0.0/16", 1), "outside"},
		{"duplicate name", strings.Replace(valid, `"name": "guest"`, `"name": "home"`, 1), `"home"`},
		{"not masked", strings.Replace(valid, "10.8.0.64/26", "10.8.0.65/26", 1), "network address"},
		{"no allowedIPs", strings.Replace(valid, `"allowedIPs": ["192.168.10.61"]`, `"allowedIPs": []`, 1), "allowedIPs"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.data))
			if err == nil {
				t.Fatal("want error")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not mention %q", err, c.want)
			}
		})
	}
}

func TestLoadWrapsPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("want error with path, got %v", err)
	}
}
