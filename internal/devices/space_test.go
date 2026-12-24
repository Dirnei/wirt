package devices

import (
	"net/netip"
	"testing"
)

func TestNextFree(t *testing.T) {
	cfg := sampleConfig(t)
	for i := range cfg.Profiles {
		if cfg.Profiles[i].Name == "guest" {
			cfg.Profiles[i].Range = netip.MustParsePrefix("10.8.0.254/31") // .255 is never assigned
		}
	}
	// allocate must skip reserved addresses even if a range held one.
	cfg.Reserved = append(cfg.Reserved, netip.MustParsePrefix("10.8.0.65/32"))
	e := newEnv(t, cfg)
	uid := e.user(t, "bob")
	e.add(t, uid, "a", "home")

	before, _ := e.svc.Devices(ctx)
	next, err := e.svc.NextFree(ctx, cfg.Profiles)
	if err != nil {
		t.Fatal(err)
	}
	if next["home"].String() != "10.8.0.66" || next["owner"].String() != "10.8.0.128" || next["guest"].String() != "10.8.0.254" {
		t.Errorf("next: %v", next)
	}
	if after, _ := e.svc.Devices(ctx); len(after) != len(before) {
		t.Error("the preview changed the devices")
	}
	for _, p := range cfg.Profiles {
		if d := e.add(t, uid, "new-"+p.Name, p.Name); d.Address != next[p.Name] {
			t.Errorf("%s: previewed %s, got %s", p.Name, next[p.Name], d.Address)
		}
	}
	next, err = e.svc.NextFree(ctx, cfg.Profiles)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := next["guest"]; ok {
		t.Errorf("full profile has a next address: %s", a)
	}
}

func use(t *testing.T, sp AddressSpace, name string) ProfileUse {
	t.Helper()
	for _, p := range sp.Profiles {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no profile %s", name)
	return ProfileUse{}
}

func TestAddressSpace(t *testing.T) {
	e := newEnv(t, nil)
	uid := e.user(t, "bob")
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		e.add(t, uid, n, "home")
	}
	sp, err := e.svc.AddressSpace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p := use(t, sp, "home"); p.Used != 5 || p.Assignable != 64 {
		t.Errorf("home: %d of %d", p.Used, p.Assignable)
	}
	// guest is 10.8.0.192/26, whose .255 is the network's last address.
	if p := use(t, sp, "guest"); p.Used != 0 || p.Assignable != 63 {
		t.Errorf("guest: %d of %d", p.Used, p.Assignable)
	}
	if len(sp.Addresses) != 256 {
		t.Fatalf("%d addresses", len(sp.Addresses))
	}
	for i, want := range map[int]AddressInfo{
		0:   {Kind: AddressUnused},
		1:   {Kind: AddressReserved},
		2:   {Kind: AddressReserved},
		3:   {Kind: AddressUnused},
		10:  {Kind: AddressReserved},
		64:  {Kind: AddressDevice, Profile: "home"},
		68:  {Kind: AddressDevice, Profile: "home"},
		69:  {Kind: AddressFree, Profile: "home"},
		128: {Kind: AddressFree, Profile: "owner"},
		144: {Kind: AddressUnused},
		255: {Kind: AddressUnused, Profile: "guest"},
	} {
		got := sp.Addresses[i]
		if got.Kind != want.Kind || got.Profile != want.Profile {
			t.Errorf("%s: %+v, want %+v", got.Addr, got, want)
		}
	}
}

func TestAddressSpaceFull(t *testing.T) {
	cfg := sampleConfig(t)
	for i := range cfg.Profiles {
		if cfg.Profiles[i].Name == "guest" {
			cfg.Profiles[i].Range = netip.MustParsePrefix("10.8.0.252/30")
		}
	}
	e := newEnv(t, cfg)
	uid := e.user(t, "alice")
	for _, n := range []string{"a", "b", "c"} {
		e.add(t, uid, n, "guest")
	}
	sp, err := e.svc.AddressSpace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p := use(t, sp, "guest"); p.Used != 3 || p.Assignable != 3 {
		t.Errorf("guest: %d of %d", p.Used, p.Assignable)
	}
}

func TestAddressSpaceLargeNetwork(t *testing.T) {
	cfg := sampleConfig(t)
	cfg.Server.Network = netip.MustParsePrefix("10.8.0.0/23")
	e := newEnv(t, cfg)
	sp, err := e.svc.AddressSpace(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sp.Addresses != nil {
		t.Errorf("%d addresses listed", len(sp.Addresses))
	}
	if p := use(t, sp, "guest"); p.Assignable != 64 {
		t.Errorf("guest: %d assignable", p.Assignable)
	}
}
