// Package wg changes the peers of the WireGuard interface. It only ever adds, updates or
// removes one named peer at a time and never replaces the peer list: the interface also holds
// peers that Ansible configures (the site gateway and fixed machines), and Wirt must never
// drop them.
package wg

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Peer is a peer as the interface reports it.
type Peer struct {
	PublicKey     wgtypes.Key
	AllowedIPs    []netip.Prefix
	Endpoint      string
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// Server is the interface's state.
type Server struct {
	PublicKey  wgtypes.Key
	ListenPort int
	Peers      []Peer
}

// WireGuard is everything Wirt may do to the interface.
type WireGuard interface {
	Device() (Server, error)
	UpsertPeer(key wgtypes.Key, addr netip.Addr) error
	RemovePeer(key wgtypes.Key) error
}

// Client is the part of wgctrl.Client the adapter uses; the fake implements it too.
type Client interface {
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
}

// Interface is the adapter for one WireGuard interface.
type Interface struct {
	client Client
	name   string
}

// New returns the adapter for the interface name, using client.
func New(client Client, name string) *Interface {
	return &Interface{client: client, name: name}
}

// Device reads the interface.
func (i *Interface) Device() (Server, error) {
	d, err := i.client.Device(i.name)
	if err != nil {
		return Server{}, fmt.Errorf("reading interface %s: %w", i.name, err)
	}
	s := Server{PublicKey: d.PublicKey, ListenPort: d.ListenPort}
	for _, p := range d.Peers {
		peer := Peer{
			PublicKey:     p.PublicKey,
			LastHandshake: p.LastHandshakeTime,
			RxBytes:       p.ReceiveBytes,
			TxBytes:       p.TransmitBytes,
		}
		if p.Endpoint != nil {
			peer.Endpoint = p.Endpoint.String()
		}
		for _, n := range p.AllowedIPs {
			if pfx, ok := prefixFromIPNet(n); ok {
				peer.AllowedIPs = append(peer.AllowedIPs, pfx)
			}
		}
		s.Peers = append(s.Peers, peer)
	}
	return s, nil
}

// UpsertPeer adds the peer, or sets its allowed IPs to addr/32 if it exists.
func (i *Interface) UpsertPeer(key wgtypes.Key, addr netip.Addr) error {
	if err := i.client.ConfigureDevice(i.name, upsertConfig(key, addr)); err != nil {
		return fmt.Errorf("adding peer to %s: %w", i.name, err)
	}
	return nil
}

// RemovePeer removes the peer. Removing a peer that is not there is not an error.
func (i *Interface) RemovePeer(key wgtypes.Key) error {
	if err := i.client.ConfigureDevice(i.name, removeConfig(key)); err != nil {
		return fmt.Errorf("removing peer from %s: %w", i.name, err)
	}
	return nil
}

// upsertConfig and removeConfig are the only places that build a wgtypes.Config. Both name
// exactly one peer and leave ReplacePeers false.
func upsertConfig(key wgtypes.Key, addr netip.Addr) wgtypes.Config {
	bits := addr.BitLen()
	return wgtypes.Config{
		ReplacePeers: false,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:         key,
			ReplaceAllowedIPs: true,
			AllowedIPs:        []net.IPNet{{IP: net.IP(addr.AsSlice()), Mask: net.CIDRMask(bits, bits)}},
		}},
	}
}

func removeConfig(key wgtypes.Key) wgtypes.Config {
	return wgtypes.Config{
		ReplacePeers: false,
		Peers:        []wgtypes.PeerConfig{{PublicKey: key, Remove: true}},
	}
}

func prefixFromIPNet(n net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(addr, ones), true
}
