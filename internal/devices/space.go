package devices

import (
	"context"
	"net/netip"

	"github.com/dirnei/wirt/internal/profiles"
	"github.com/dirnei/wirt/internal/store"
)

// NextFree returns, by profile name, the address the next device of each profile would get. A
// full profile is missing from the map. It is a preview: AddDevice decides.
func (s *Service) NextFree(ctx context.Context, ps []profiles.Profile) (map[string]netip.Addr, error) {
	out := make(map[string]netip.Addr, len(ps))
	err := s.st.Read(ctx, func(tx *store.Tx) error {
		for _, p := range ps {
			a, err := s.allocate(tx, p)
			if IsUserError(err) {
				continue // full
			}
			if err != nil {
				return err
			}
			out[p.Name] = a
		}
		return nil
	})
	return out, err
}

// MaxMapSize is the largest network AddressSpace lists address by address.
const MaxMapSize = 256

// AddressKind says what an address of the tunnel network is used for.
type AddressKind int

// Address kinds.
const (
	AddressUnused   AddressKind = iota // in no profile, or never assigned
	AddressFree                        // free in a profile
	AddressDevice                      // held by a device
	AddressReserved                    // the server or a reserved address
)

// AddressInfo is one address of the tunnel network. Profile is empty outside every profile.
type AddressInfo struct {
	Addr    netip.Addr
	Kind    AddressKind
	Profile string
}

// ProfileUse counts a profile's addresses.
type ProfileUse struct {
	profiles.Profile
	Used       int
	Assignable int64
}

// AddressSpace is how the tunnel network is used. Addresses is nil for a network larger than
// MaxMapSize.
type AddressSpace struct {
	Network   netip.Prefix
	Profiles  []ProfileUse
	Addresses []AddressInfo
}

// AddressSpace returns the use of the tunnel network.
func (s *Service) AddressSpace(ctx context.Context) (AddressSpace, error) {
	ds, err := s.Devices(ctx)
	if err != nil {
		return AddressSpace{}, err
	}
	held := make(map[netip.Addr]bool, len(ds))
	used := map[string]int{}
	for _, d := range ds {
		held[d.Address] = true
		used[d.Profile]++
	}
	net := s.cfg.Server.Network
	first, last := net.Addr(), lastAddr(net)
	sp := AddressSpace{Network: net}
	for _, p := range s.cfg.Profiles {
		// Loading the file made sure that no range holds the server or a reserved address, so only
		// the network's ends are left out.
		n := size(p.Range)
		for i, end := range []netip.Addr{first, last} {
			if p.Range.Contains(end) && (i == 0 || last != first) {
				n--
			}
		}
		sp.Profiles = append(sp.Profiles, ProfileUse{Profile: p, Used: used[p.Name], Assignable: n})
	}
	if size(net) > MaxMapSize {
		return sp, nil
	}
	for a := first; net.Contains(a); a = a.Next() {
		info := AddressInfo{Addr: a}
		for _, p := range s.cfg.Profiles {
			if p.Range.Contains(a) {
				info.Profile = p.Name
			}
		}
		switch {
		case s.cfg.IsReserved(a):
			info.Kind = AddressReserved
		case held[a]:
			info.Kind = AddressDevice
		case info.Profile != "" && a != first && a != last:
			info.Kind = AddressFree
		}
		sp.Addresses = append(sp.Addresses, info)
	}
	return sp, nil
}

// size is the number of addresses in p, capped for ranges no one could fill.
func size(p netip.Prefix) int64 {
	return int64(1) << min(p.Addr().BitLen()-p.Bits(), 62)
}
