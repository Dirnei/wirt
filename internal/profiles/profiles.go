// Package profiles reads profiles.json, the file Ansible writes for Wirt. Wirt never changes it.
package profiles

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

// Version is the only file format version Wirt understands.
const Version = 1

type fileJSON struct {
	Version  int           `json:"version"`
	Server   serverJSON    `json:"server"`
	Reserved []string      `json:"reserved"`
	Profiles []profileJSON `json:"profiles"`
}

type serverJSON struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Network   string `json:"network"`
	Endpoint  string `json:"endpoint"`
}

type profileJSON struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Range       string   `json:"range"`
	AllowedIPs  []string `json:"allowedIPs"`
	DNS         []string `json:"dns"`
	MTU         int      `json:"mtu"`
}

// Server is the WireGuard server the devices connect to.
type Server struct {
	Interface string
	Address   netip.Addr
	Network   netip.Prefix
	Endpoint  string
}

// Profile is an address range and what a device in it routes into the tunnel.
type Profile struct {
	Name        string
	Description string
	Range       netip.Prefix
	AllowedIPs  []netip.Prefix
	DNS         []netip.Addr
	MTU         int
}

// Config is a validated profiles file.
type Config struct {
	Server   Server
	Reserved []netip.Prefix
	Profiles []Profile
}

// Profile returns the profile with the given name.
func (c *Config) Profile(name string) (Profile, bool) {
	for _, p := range c.Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// IsReserved reports whether addr belongs to the server or an Ansible peer.
func (c *Config) IsReserved(addr netip.Addr) bool {
	if addr == c.Server.Address {
		return true
	}
	for _, r := range c.Reserved {
		if r.Contains(addr) {
			return true
		}
	}
	return false
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("profiles file %s does not exist", path)
		}
		return nil, fmt.Errorf("reading profiles file %s: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("profiles file %s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates a profiles file. Unknown fields are an error.
func Parse(data []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f fileJSON
	if err := dec.Decode(&f); err != nil {
		var syn *json.SyntaxError
		if errors.As(err, &syn) {
			return nil, fmt.Errorf("invalid JSON at byte %d: %w", syn.Offset, err)
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("invalid JSON at byte %d: file ends too early", len(data))
		}
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid JSON: more than one value")
	}
	if f.Version != Version {
		return nil, fmt.Errorf("unknown version %d (want %d)", f.Version, Version)
	}
	return build(f)
}

func build(f fileJSON) (*Config, error) {
	var cfg Config
	var err error
	s := f.Server
	if s.Interface == "" {
		return nil, errors.New("server.interface is empty")
	}
	if s.Endpoint == "" {
		return nil, errors.New("server.endpoint is empty")
	}
	if cfg.Server.Address, err = netip.ParseAddr(s.Address); err != nil {
		return nil, fmt.Errorf("server.address: %w", err)
	}
	if cfg.Server.Network, err = netip.ParsePrefix(s.Network); err != nil {
		return nil, fmt.Errorf("server.network: %w", err)
	}
	cfg.Server.Network = cfg.Server.Network.Masked()
	cfg.Server.Interface, cfg.Server.Endpoint = s.Interface, s.Endpoint
	if !cfg.Server.Network.Contains(cfg.Server.Address) {
		return nil, fmt.Errorf("server address %s is not in network %s", cfg.Server.Address, cfg.Server.Network)
	}

	for _, r := range f.Reserved {
		p, err := parsePrefixOrAddr(r)
		if err != nil {
			return nil, fmt.Errorf("reserved %q: %w", r, err)
		}
		cfg.Reserved = append(cfg.Reserved, p)
	}

	names := map[string]bool{}
	for i, pj := range f.Profiles {
		if pj.Name == "" {
			return nil, fmt.Errorf("profile %d has no name", i+1)
		}
		if names[pj.Name] {
			return nil, fmt.Errorf("profile name %q is used twice", pj.Name)
		}
		names[pj.Name] = true
		p := Profile{Name: pj.Name, Description: pj.Description, MTU: pj.MTU}
		if p.Range, err = netip.ParsePrefix(pj.Range); err != nil {
			return nil, fmt.Errorf("profile %s: range: %w", pj.Name, err)
		}
		if p.Range != p.Range.Masked() {
			return nil, fmt.Errorf("profile %s: range %s is not a network address (did you mean %s?)", pj.Name, p.Range, p.Range.Masked())
		}
		if len(pj.AllowedIPs) == 0 {
			return nil, fmt.Errorf("profile %s: allowedIPs is empty", pj.Name)
		}
		for _, a := range pj.AllowedIPs {
			ap, err := parsePrefixOrAddr(a)
			if err != nil {
				return nil, fmt.Errorf("profile %s: allowedIPs %q: %w", pj.Name, a, err)
			}
			p.AllowedIPs = append(p.AllowedIPs, ap)
		}
		for _, d := range pj.DNS {
			da, err := netip.ParseAddr(d)
			if err != nil {
				return nil, fmt.Errorf("profile %s: dns %q: %w", pj.Name, d, err)
			}
			p.DNS = append(p.DNS, da)
		}
		if p.MTU != 0 && (p.MTU < 1280 || p.MTU > 1500) {
			return nil, fmt.Errorf("profile %s: mtu %d is outside 1280-1500", pj.Name, p.MTU)
		}
		cfg.Profiles = append(cfg.Profiles, p)
	}
	if err := cfg.checkRanges(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) checkRanges() error {
	n := c.Server.Network
	for i, p := range c.Profiles {
		if !n.Contains(p.Range.Addr()) || p.Range.Bits() < n.Bits() {
			return fmt.Errorf("profile %s: range %s is outside the network %s", p.Name, p.Range, n)
		}
		if p.Range.Contains(c.Server.Address) {
			return fmt.Errorf("profile %s: range %s contains the server address %s", p.Name, p.Range, c.Server.Address)
		}
		for _, r := range c.Reserved {
			if p.Range.Overlaps(r) {
				return fmt.Errorf("profile %s: range %s overlaps the reserved address %s", p.Name, p.Range, r)
			}
		}
		for _, q := range c.Profiles[:i] {
			if p.Range.Overlaps(q.Range) {
				return fmt.Errorf("profiles %s (%s) and %s (%s) overlap", q.Name, q.Range, p.Name, p.Range)
			}
		}
	}
	return nil
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
