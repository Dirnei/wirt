package peerfile

import (
	"bufio"
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var entries = []Entry{
	{Comment: "bob/pixel", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Address: netip.MustParseAddr("10.8.0.64")},
	{Comment: "alice/phone\nx", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=", Address: netip.MustParseAddr("10.8.0.192")},
}

// parse reads the file the way wg addconf does: sections and key = value lines.
func parse(t *testing.T, data []byte) []map[string]string {
	t.Helper()
	var peers []map[string]string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case line == "[Peer]":
			peers = append(peers, map[string]string{})
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok || len(peers) == 0 {
				t.Fatalf("not a WireGuard config line: %q", line)
			}
			peers[len(peers)-1][strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return peers
}

func TestRenderParses(t *testing.T) {
	peers := parse(t, Render(entries))
	if len(peers) != 2 {
		t.Fatalf("peers: %v", peers)
	}
	if peers[0]["PublicKey"] != entries[0].PublicKey || peers[0]["AllowedIPs"] != "10.8.0.64/32" {
		t.Errorf("peer 0: %v", peers[0])
	}
	if len(peers[1]) != 2 {
		t.Errorf("newline in comment leaked into a key: %v", peers[1])
	}
}

func TestWriteReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peers.conf")
	if err := Write(path, entries); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, entries[:1]); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(parse(t, data)); n != 1 {
		t.Errorf("want 1 peer, got %d", n)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", st.Mode().Perm())
		}
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".peers-*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestFailedWriteKeepsOldFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "peers.conf")
	if err := Write(path, entries); err != nil {
		t.Fatal(err)
	}
	// A directory in place of the target makes the rename fail after the temp file is written,
	// like a crash before the rename: the old content must still be readable elsewhere.
	bad := filepath.Join(dir, "sub")
	if err := os.Mkdir(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(bad, "peers.conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(bad, "peers.conf"), entries[:1]); err == nil {
		t.Fatal("want error")
	}
	data, _ := os.ReadFile(path)
	if n := len(parse(t, data)); n != 2 {
		t.Errorf("old file changed: %d peers", n)
	}
	left, _ := filepath.Glob(filepath.Join(bad, ".peers-*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
