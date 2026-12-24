package devices

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	gzqr "github.com/makiuchi-d/gozxing/qrcode"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/dirnei/wirt/internal/profiles"
	"github.com/dirnei/wirt/internal/store"
	"github.com/dirnei/wirt/internal/wg"
)

const secret = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // 32 bytes

type env struct {
	svc      *Service
	st       *store.Store
	fake     *wg.Fake
	peerFile string
	gateway  wgtypes.Key
	desktop  wgtypes.Key
	cfg      *profiles.Config
}

func sampleConfig(t *testing.T) *profiles.Config {
	t.Helper()
	cfg, err := profiles.Load(filepath.Join("..", "..", "testdata", "profiles-guest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func pub(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func newEnv(t *testing.T, cfg *profiles.Config) *env {
	t.Helper()
	if cfg == nil {
		cfg = sampleConfig(t)
	}
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fake := wg.NewFake("wg0")
	e := &env{st: st, fake: fake, peerFile: filepath.Join(dir, "peers.conf"), gateway: pub(t), desktop: pub(t), cfg: cfg}
	fake.AddForeignPeer(e.gateway, "10.8.0.10/32")
	fake.AddForeignPeer(e.desktop, "10.8.0.2/32")
	seal, err := NewSealer(secret)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = New(st, wg.New(fake, "wg0"), cfg, seal, e.peerFile, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return e
}

var ctx = context.Background()

func (e *env) user(t *testing.T, name string) int64 {
	t.Helper()
	id, err := e.svc.CreateUser(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *env) add(t *testing.T, uid int64, name, profile string) store.Device {
	t.Helper()
	d, err := e.svc.AddDevice(ctx, uid, name, profile)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (e *env) peerFileKeys(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(e.peerFile)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, line := range strings.Split(string(data), "\n") {
		if k, ok := strings.CutPrefix(line, "PublicKey = "); ok {
			keys = append(keys, k)
		}
	}
	return keys
}

func (e *env) hasPeer(k string) bool {
	for _, p := range e.fake.Peers() {
		if p.PublicKey.String() == k {
			return true
		}
	}
	return false
}

func isRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !IsUserError(err) || !strings.Contains(err.Error(), want) {
		t.Fatalf("want refusal mentioning %q, got %v", want, err)
	}
}

func TestUsers(t *testing.T) {
	e := newEnv(t, nil)
	id := e.user(t, "alice")
	_, err := e.svc.CreateUser(ctx, "alice")
	isRefusal(t, err, "already exists")
	e.add(t, id, "pixel", "guest")
	isRefusal(t, e.svc.DeleteUser(ctx, id), "pixel")
	if err := e.svc.RenameUser(ctx, id, "Alice"); err != nil {
		t.Fatal(err)
	}
	users, _ := e.svc.Users(ctx)
	if len(users) != 1 || users[0].Name != "Alice" {
		t.Errorf("users: %+v", users)
	}
}

func TestAllowedProfiles(t *testing.T) {
	e := newEnv(t, nil)
	id := e.user(t, "alice")
	if err := e.svc.SetUserProfiles(ctx, id, []string{"guest"}); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.AddDevice(ctx, id, "laptop", "home")
	isRefusal(t, err, "guest")
	u, _, _ := e.svc.User(ctx, id)
	if ps := e.svc.AllowedProfiles(u); len(ps) != 1 || ps[0].Name != "guest" {
		t.Errorf("allowed: %+v", ps)
	}

	bob := e.user(t, "bob")
	e.add(t, bob, "pixel", "home")
	isRefusal(t, e.svc.SetUserProfiles(ctx, bob, []string{"guest"}), "pixel")
	isRefusal(t, e.svc.SetUserProfiles(ctx, bob, []string{"nope"}), "no profile")
	u, _, _ = e.svc.User(ctx, bob)
	if len(e.svc.AllowedProfiles(u)) != 3 {
		t.Error("user without limit should see every profile")
	}
}

func TestAddressAllocation(t *testing.T) {
	e := newEnv(t, nil)
	id := e.user(t, "bob")
	a := e.add(t, id, "a", "home")
	b := e.add(t, id, "b", "home")
	if a.Address.String() != "10.8.0.64" || b.Address.String() != "10.8.0.65" {
		t.Fatalf("addresses %s %s", a.Address, b.Address)
	}
	if err := e.svc.RemoveDevice(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	c := e.add(t, id, "c", "home")
	if c.Address.String() != "10.8.0.64" {
		t.Errorf("freed address not reused: %s", c.Address)
	}
	_, err := e.svc.AddDevice(ctx, id, "c", "home")
	isRefusal(t, err, "already has a device named c")
}

func TestLastAddressSkippedAndFull(t *testing.T) {
	cfg := sampleConfig(t)
	// guest becomes 10.8.0.252/30: .252-.255, of which .255 is the network's last address.
	for i := range cfg.Profiles {
		if cfg.Profiles[i].Name == "guest" {
			cfg.Profiles[i].Range = netip.MustParsePrefix("10.8.0.252/30")
		}
	}
	e := newEnv(t, cfg)
	id := e.user(t, "alice")
	var got []string
	for _, n := range []string{"a", "b", "c"} {
		got = append(got, e.add(t, id, n, "guest").Address.String())
	}
	if strings.Join(got, ",") != "10.8.0.252,10.8.0.253,10.8.0.254" {
		t.Errorf("addresses %v", got)
	}
	_, err := e.svc.AddDevice(ctx, id, "d", "guest")
	isRefusal(t, err, "full")
}

func TestMoveDevice(t *testing.T) {
	e := newEnv(t, nil)
	id := e.user(t, "bob")
	d := e.add(t, id, "pixel", "home")
	if err := e.svc.MoveDevice(ctx, d.ID, "guest"); err != nil {
		t.Fatal(err)
	}
	m, _ := e.svc.Device(ctx, d.ID)
	if m.Profile != "guest" || !netip.MustParsePrefix("10.8.0.192/26").Contains(m.Address) || !m.ConfigChanged || m.PublicKey != d.PublicKey {
		t.Errorf("moved: %+v", m)
	}
	for _, p := range e.fake.Peers() {
		if p.PublicKey.String() == m.PublicKey && p.AllowedIPs[0].IP.String() != m.Address.String() {
			t.Errorf("peer still has %v", p.AllowedIPs)
		}
	}
	if _, _, err := e.svc.Config(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	m, _ = e.svc.Device(ctx, d.ID)
	if m.ConfigChanged {
		t.Error("config_changed not cleared after download")
	}
}

func TestRenewKeys(t *testing.T) {
	e := newEnv(t, nil)
	d := e.add(t, e.user(t, "bob"), "pixel", "home")
	if err := e.svc.RenewKeys(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	n, _ := e.svc.Device(ctx, d.ID)
	if n.PublicKey == d.PublicKey || e.hasPeer(d.PublicKey) || !e.hasPeer(n.PublicKey) {
		t.Errorf("old key %v present, new key %v present", e.hasPeer(d.PublicKey), e.hasPeer(n.PublicKey))
	}
	if keys := e.peerFileKeys(t); len(keys) != 1 || keys[0] != n.PublicKey {
		t.Errorf("peer file: %v", keys)
	}
}

func TestPrivateKeySealed(t *testing.T) {
	e := newEnv(t, nil)
	d := e.add(t, e.user(t, "bob"), "pixel", "home")
	cfg, _, err := e.svc.Config(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	priv := strings.TrimPrefix(strings.Split(cfg, "\n")[1], "PrivateKey = ")
	raw, _ := base64.StdEncoding.DecodeString(priv)
	if bytes.Contains(d.PrivateKey, []byte(priv)) || bytes.Contains(d.PrivateKey, raw) {
		t.Fatal("stored blob contains the private key")
	}
	data, _ := os.ReadFile(filepath.Join(filepath.Dir(e.peerFile), store.FileName))
	if bytes.Contains(data, []byte(priv)) {
		t.Fatal("database file contains the private key")
	}
	other, _ := NewSealer(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if _, err := other.Open(d.ID, d.PrivateKey); err == nil {
		t.Error("wrong key opened the sealed private key")
	}
	s, _ := NewSealer(secret)
	if _, err := s.Open(d.ID+1, d.PrivateKey); err == nil {
		t.Error("sealed key opened for another device id")
	}
	if _, err := NewSealer(""); err == nil {
		t.Error("empty WIRT_SECRET_KEY accepted")
	}
}

// The run the spec asks for: foreign peers present, every kind of change, and a check of every
// configuration sent to the interface.
func TestNeverTouchesForeignPeers(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	uid := e.user(t, "bob")
	a := e.add(t, uid, "a", "home")
	b := e.add(t, uid, "b", "home")
	if err := e.svc.MoveDevice(ctx, a.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RenewKeys(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RemoveDevice(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}

	removable := map[wgtypes.Key]bool{}
	for _, k := range []string{a.PublicKey, b.PublicKey} { // a removed, b's old key renewed
		key, _ := wgtypes.ParseKey(k)
		removable[key] = true
	}
	if len(e.fake.Configs) == 0 {
		t.Fatal("no configurations recorded")
	}
	for i, c := range e.fake.Configs {
		if c.ReplacePeers {
			t.Fatalf("config %d replaces the peer list", i)
		}
		for _, p := range c.Peers {
			if p.PublicKey == e.gateway || p.PublicKey == e.desktop {
				t.Fatalf("config %d names an Ansible peer", i)
			}
			if p.Remove && !removable[p.PublicKey] {
				t.Fatalf("config %d removes a key that is not a removed Wirt device", i)
			}
		}
	}
	if !e.hasPeer(e.gateway.String()) || !e.hasPeer(e.desktop.String()) {
		t.Fatal("an Ansible peer is gone")
	}
}

func TestForeignPeersLoggedOnce(t *testing.T) {
	e := newEnv(t, nil)
	var buf bytes.Buffer
	e.svc.log = slog.New(slog.NewTextHandler(&buf, nil))
	e.add(t, e.user(t, "bob"), "a", "home")
	if err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, k := range []wgtypes.Key{e.gateway, e.desktop} {
		if n := strings.Count(out, k.String()); n != 1 {
			t.Errorf("foreign peer logged %d times", n)
		}
	}
	if strings.Count(out, "not one of Wirt's devices") != 2 {
		t.Errorf("want two warnings:\n%s", out)
	}
}

func TestFailureLeavesNothing(t *testing.T) {
	e := newEnv(t, nil)
	uid := e.user(t, "bob")
	e.add(t, uid, "a", "home")
	before, _ := os.ReadFile(e.peerFile)

	e.fake.FailNext = true
	if _, err := e.svc.AddDevice(ctx, uid, "b", "home"); err == nil {
		t.Fatal("want error")
	}
	e.fake.Missing = true
	if _, err := e.svc.AddDevice(ctx, uid, "c", "home"); err == nil {
		t.Fatal("want error with missing interface")
	}
	ds, _ := e.svc.Devices(ctx)
	if len(ds) != 1 {
		t.Errorf("devices stored despite failure: %d", len(ds))
	}
	after, _ := os.ReadFile(e.peerFile)
	if !bytes.Equal(before, after) {
		t.Error("peer file changed")
	}

	e.fake.Missing = false
	e.fake.FailNext = true
	if err := e.svc.RemoveDevice(ctx, ds[0].ID); err == nil {
		t.Fatal("want error")
	}
	d, err := e.svc.Device(ctx, ds[0].ID)
	if err != nil || d.State != store.StateActive {
		t.Errorf("after failed removal: %+v %v", d, err)
	}
}

func TestReconcileRestoresPeers(t *testing.T) {
	e := newEnv(t, nil)
	uid := e.user(t, "bob")
	a := e.add(t, uid, "a", "home")
	b := e.add(t, uid, "b", "guest")
	e.fake.Reset()
	if err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.hasPeer(a.PublicKey) || !e.hasPeer(b.PublicKey) {
		t.Error("peers not restored")
	}
}

func TestInterruptedRemoval(t *testing.T) {
	e := newEnv(t, nil)
	d := e.add(t, e.user(t, "bob"), "a", "home")
	if err := e.st.Write(ctx, func(tx *store.Tx) error { return tx.SetDeviceState(d.ID, store.StateRemoving) }); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if e.hasPeer(d.PublicKey) {
		t.Error("peer still there")
	}
	if _, err := e.svc.Device(ctx, d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("device still stored: %v", err)
	}
	if keys := e.peerFileKeys(t); len(keys) != 0 {
		t.Errorf("peer file: %v", keys)
	}
}

func TestCheck(t *testing.T) {
	e := newEnv(t, nil)
	uid := e.user(t, "bob")
	e.add(t, uid, "phone", "guest")
	for i := 0; i < 40; i++ {
		e.add(t, uid, "h"+string(rune('a'+i%26))+string(rune('a'+i/26)), "home")
	}
	ds, _ := e.svc.Devices(ctx)

	if p := Check(e.cfg, ds); len(p) != 0 {
		t.Fatalf("sample config: %v", p)
	}
	noGuest, _ := profiles.Parse(mustRead(t, "guest"))
	p := Check(noGuest, ds)
	if len(p) != 1 || !strings.Contains(p[0].String(), "guest") || !strings.Contains(p[0].String(), "phone") {
		t.Errorf("removed profile: %v", p)
	}
	shrunk := *e.cfg
	shrunk.Profiles = append([]profiles.Profile(nil), e.cfg.Profiles...)
	for i := range shrunk.Profiles {
		if shrunk.Profiles[i].Name == "home" {
			shrunk.Profiles[i].Range = netip.MustParsePrefix("10.8.0.64/27")
		}
	}
	p = Check(&shrunk, ds)
	if len(p) != 8 || !strings.Contains(p[0].String(), "10.8.0.96") {
		t.Errorf("shrunk range: %d problems, first %v", len(p), p)
	}
	grown := *e.cfg
	grown.Profiles = append([]profiles.Profile(nil), e.cfg.Profiles...)
	for i := range grown.Profiles {
		if grown.Profiles[i].Name == "owner" {
			grown.Profiles[i].Range = netip.MustParsePrefix("10.8.0.128/27")
		}
	}
	if p := Check(&grown, ds); len(p) != 0 {
		t.Errorf("grown range: %v", p)
	}
}

// mustRead returns the sample profiles file with one profile left out.
func mustRead(t *testing.T, without string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "profiles-guest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	var kept []any
	for _, p := range f["profiles"].([]any) {
		if p.(map[string]any)["name"] != without {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(f["profiles"].([]any)) {
		t.Fatalf("profile %s not found in sample", without)
	}
	f["profiles"] = kept
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestConfigGoldenAndQR(t *testing.T) {
	cfg := sampleConfig(t)
	p, _ := cfg.Profile("home")
	got := RenderConfig(ConfigInput{
		PrivateKey:      "cPrivateKeyPrivateKeyPrivateKeyPrivateKey0=",
		Address:         netip.MustParseAddr("10.8.0.64"),
		Profile:         p,
		ServerPublicKey: "sServerKeyServerKeyServerKeyServerKeyServ0=",
		Endpoint:        cfg.Server.Endpoint,
	})
	golden := filepath.Join("testdata", "device.conf.golden")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		os.MkdirAll("testdata", 0o755)
		os.WriteFile(golden, []byte(got), 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("config differs from golden file:\n%s", got)
	}

	img, err := QRCode(got)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := png.Decode(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(decoded)
	if err != nil {
		t.Fatal(err)
	}
	res, err := gzqr.NewQRCodeReader().Decode(bmp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.GetText() != got {
		t.Errorf("QR text differs:\n%s", res.GetText())
	}
}

func TestConfigFileName(t *testing.T) {
	cases := map[string]string{
		"pixel":                   "pixel.conf",
		"Bob's Pixel 8":           "Bobs-Pixel-8.conf",
		"a-very-long-device-name": "a-very-long-dev.conf",
		"äöü":                     "wirt.conf",
	}
	for in, want := range cases {
		if got := ConfigFileName(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
