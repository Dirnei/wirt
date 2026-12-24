package wg

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Fake is an in-memory WireGuard interface for tests and local development. It applies
// configurations the way the kernel does, including ReplacePeers, and records every one, so
// tests can prove that Wirt never sends a configuration that would drop other peers.
type Fake struct {
	mu      sync.Mutex
	name    string
	private wgtypes.Key
	port    int
	peers   []wgtypes.Peer
	// Configs holds every configuration sent, in order.
	Configs []wgtypes.Config
	// Missing makes the interface not exist.
	Missing bool
	// FailNext makes the next ConfigureDevice fail.
	FailNext bool
	// After, when set, runs after each configuration that was applied.
	After func()
}

// NewFake returns a fake interface with a fresh server key.
func NewFake(name string) *Fake {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		panic(err)
	}
	return &Fake{name: name, private: k, port: 51820}
}

// AddForeignPeer puts a peer on the interface that Wirt did not create.
func (f *Fake) AddForeignPeer(key wgtypes.Key, allowed string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := wgtypes.Peer{PublicKey: key, LastHandshakeTime: time.Now()}
	if n, err := parseCIDR(allowed); err == nil {
		p.AllowedIPs = append(p.AllowedIPs, n)
	}
	f.peers = append(f.peers, p)
}

// SetHandshake gives a peer a latest handshake, as if its device had connected then.
func (f *Fake) SetHandshake(key wgtypes.Key, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := f.index(key); i >= 0 {
		f.peers[i].LastHandshakeTime = at
	}
}

// Reset removes every peer, like an interface that was recreated without peers.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peers = nil
}

// Peers returns a copy of the current peers.
func (f *Fake) Peers() []wgtypes.Peer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]wgtypes.Peer(nil), f.peers...)
}

// Device implements Client.
func (f *Fake) Device(name string) (*wgtypes.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Missing || name != f.name {
		return nil, os.ErrNotExist
	}
	return &wgtypes.Device{
		Name:       f.name,
		PrivateKey: f.private,
		PublicKey:  f.private.PublicKey(),
		ListenPort: f.port,
		Peers:      append([]wgtypes.Peer(nil), f.peers...),
	}, nil
}

// ConfigureDevice implements Client.
func (f *Fake) ConfigureDevice(name string, cfg wgtypes.Config) error {
	err := f.configure(name, cfg)
	if err == nil && f.After != nil {
		f.After()
	}
	return err
}

func (f *Fake) configure(name string, cfg wgtypes.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Configs = append(f.Configs, cfg)
	if f.Missing || name != f.name {
		return os.ErrNotExist
	}
	if f.FailNext {
		f.FailNext = false
		return errors.New("fake: configure failed")
	}
	if cfg.ReplacePeers {
		f.peers = nil
	}
	for _, pc := range cfg.Peers {
		i := f.index(pc.PublicKey)
		if pc.Remove {
			if i >= 0 {
				f.peers = append(f.peers[:i], f.peers[i+1:]...)
			}
			continue
		}
		if pc.UpdateOnly && i < 0 {
			continue
		}
		if i < 0 {
			f.peers = append(f.peers, wgtypes.Peer{PublicKey: pc.PublicKey})
			i = len(f.peers) - 1
		}
		if pc.ReplaceAllowedIPs {
			f.peers[i].AllowedIPs = nil
		}
		f.peers[i].AllowedIPs = append(f.peers[i].AllowedIPs, pc.AllowedIPs...)
	}
	return nil
}

func (f *Fake) index(k wgtypes.Key) int {
	for i, p := range f.peers {
		if p.PublicKey == k {
			return i
		}
	}
	return -1
}

func parseCIDR(s string) (n net.IPNet, err error) {
	_, ipn, err := net.ParseCIDR(s)
	if err != nil {
		return n, fmt.Errorf("fake: %w", err)
	}
	return *ipn, nil
}
