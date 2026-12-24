// Package peerfile writes Wirt's peers in WireGuard configuration format. The server's
// wg0.conf loads the file with `PostUp = wg addconf`, so a restart of the interface brings
// back exactly Wirt's peers.
package peerfile

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Entry is one peer.
type Entry struct {
	Comment   string // e.g. "alice/pixel"
	PublicKey string
	Address   netip.Addr
}

// Render returns the file content.
func Render(entries []Entry) []byte {
	var b strings.Builder
	b.WriteString("# Written by Wirt. Do not edit: every change in Wirt rewrites this file.\n")
	for _, e := range entries {
		comment := strings.NewReplacer("\n", " ", "\r", " ").Replace(e.Comment)
		fmt.Fprintf(&b, "\n[Peer]\n# wirt %s\nPublicKey = %s\nAllowedIPs = %s/%d\n",
			comment, e.PublicKey, e.Address, e.Address.BitLen())
	}
	return []byte(b.String())
}

// Write replaces the file at path atomically: a temporary file in the same directory,
// synced to disk, mode 0600, then renamed over the old one.
func Write(path string, entries []Entry) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".peers-*.conf")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { tmp.Close(); os.Remove(name) }
	if err := tmp.Chmod(0o600); err != nil && !isWindows() {
		cleanup()
		return err
	}
	if _, err := tmp.Write(Render(entries)); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

func isWindows() bool { return os.PathSeparator == '\\' }
