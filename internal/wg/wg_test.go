package wg

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func key(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func TestConfigsNameOnePeerAndNeverReplace(t *testing.T) {
	k := key(t)
	for name, cfg := range map[string]wgtypes.Config{
		"upsert": upsertConfig(k, netip.MustParseAddr("10.8.0.64")),
		"remove": removeConfig(k),
	} {
		if cfg.ReplacePeers {
			t.Errorf("%s: ReplacePeers is true", name)
		}
		if len(cfg.Peers) != 1 || cfg.Peers[0].PublicKey != k {
			t.Errorf("%s: want exactly the one peer, got %+v", name, cfg.Peers)
		}
		if cfg.PrivateKey != nil || cfg.ListenPort != nil || cfg.FirewallMark != nil {
			t.Errorf("%s: touches interface settings", name)
		}
	}
	up := upsertConfig(k, netip.MustParseAddr("10.8.0.64")).Peers[0]
	if !up.ReplaceAllowedIPs || len(up.AllowedIPs) != 1 || up.AllowedIPs[0].String() != "10.8.0.64/32" {
		t.Errorf("upsert allowed IPs: %+v", up)
	}
}

func TestAdapterAgainstFake(t *testing.T) {
	f := NewFake("wg0")
	foreign := key(t)
	f.AddForeignPeer(foreign, "10.8.0.10/32")
	i := New(f, "wg0")
	mine := key(t)
	if err := i.UpsertPeer(mine, netip.MustParseAddr("10.8.0.64")); err != nil {
		t.Fatal(err)
	}
	if err := i.UpsertPeer(mine, netip.MustParseAddr("10.8.0.65")); err != nil {
		t.Fatal(err)
	}
	s, err := i.Device()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Peers) != 2 {
		t.Fatalf("peers: %+v", s.Peers)
	}
	for _, p := range s.Peers {
		if p.PublicKey == mine && (len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != "10.8.0.65/32") {
			t.Errorf("mine: %+v", p.AllowedIPs)
		}
	}
	if err := i.RemovePeer(mine); err != nil {
		t.Fatal(err)
	}
	if ps := f.Peers(); len(ps) != 1 || ps[0].PublicKey != foreign {
		t.Errorf("after remove: %+v", ps)
	}
	f.Missing = true
	if _, err := i.Device(); err == nil {
		t.Error("missing interface: want error")
	}
}
