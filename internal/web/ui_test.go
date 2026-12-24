package web

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/dirnei/wirt/internal/store"
	"github.com/dirnei/wirt/internal/wg"
)

func (h *harness) user(t *testing.T, name string, limits ...string) int64 {
	t.Helper()
	id, err := h.svc.CreateUser(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.SetUserProfiles(context.Background(), id, limits); err != nil {
		t.Fatal(err)
	}
	return id
}

func (h *harness) device(t *testing.T, uid int64, name, profile string) store.Device {
	t.Helper()
	d, err := h.svc.AddDevice(context.Background(), uid, name, profile)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (h *harness) connect(t *testing.T, d store.Device, ago time.Duration) {
	t.Helper()
	k, err := wgtypes.ParseKey(d.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	h.fake.SetHandshake(k, time.Now().Add(-ago))
}

var (
	tagRe   = regexp.MustCompile(`<[^>]*>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// text is the page as read: no tags, single spaces.
func text(page string) string {
	return spaceRe.ReplaceAllString(tagRe.ReplaceAllString(page, " "), " ")
}

func wants(t *testing.T, page string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(page, w) {
			t.Errorf("page lacks %q", w)
		}
	}
}

func lacks(t *testing.T, page string, not ...string) {
	t.Helper()
	for _, n := range not {
		if strings.Contains(page, n) {
			t.Errorf("page has %q", n)
		}
	}
}

func TestStaticFiles(t *testing.T) {
	h := newHarness(t, "")
	for path, ct := range map[string]string{
		"/static/schibsted-grotesk.woff2":   "font/woff2",
		"/static/schibsted-grotesk-OFL.txt": "text/plain",
		"/static/favicon.svg":               "image/svg+xml",
		"/static/wirt.css":                  "text/css",
	} {
		resp, err := http.Get(h.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body(t, resp)
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), ct) {
			t.Errorf("%s: %d %q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
}

// The Content-Security-Policy drops inline styles silently, and the tunnel may be all a browser
// reaches.
func TestPagesKeepToThePolicy(t *testing.T) {
	h := newHarness(t, "")
	c, _ := h.login(t)
	pages := map[string]string{
		"empty devices": h.get(t, c, "/devices", http.StatusOK),
		"empty new":     h.get(t, c, "/devices/new", http.StatusOK),
		"empty users":   h.get(t, c, "/users", http.StatusOK),
		"login":         h.get(t, client(t), "/login", http.StatusOK),
	}
	uid := h.user(t, "bob")
	d := h.device(t, uid, "pixel", "home")
	if err := h.svc.MoveDevice(context.Background(), d.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/devices", "/devices/new", "/users", "/users/" + itoa(uid), "/devices/" + itoa(d.ID), "/profiles"} {
		pages[p] = h.get(t, c, p, http.StatusOK)
	}
	other := regexp.MustCompile(`(?:src|href|action)="(?:https?:)?//`)
	const source = `<a href="https://github.com/dirnei/wirt">Source code</a>`
	for name, page := range pages {
		if strings.Contains(page, "style=") || strings.Contains(page, "<style") {
			t.Errorf("%s has an inline style", name)
		}
		if strings.Count(page, source) != 1 {
			t.Errorf("%s does not link to the source", name)
		}
		if m := other.FindString(strings.Replace(page, source, "", 1)); m != "" {
			t.Errorf("%s loads from another host: %s", name, m)
		}
		if strings.Contains(page, "ZgotmplZ") || strings.Contains(page, "<no value>") {
			t.Errorf("%s has a broken value", name)
		}
	}
	css, err := os.ReadFile("static/wirt.css")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`url\("?(?:https?:)?//|@import`).Match(css) {
		t.Error("the stylesheet loads from another host")
	}
}

func luminance(t *testing.T, hex string) float64 {
	t.Helper()
	var l float64
	for i, w := range []float64{.2126, .7152, .0722} {
		n, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatal(err)
		}
		v := float64(n) / 255
		if v <= .04045 {
			v /= 12.92
		} else {
			v = math.Pow((v+.055)/1.055, 2.4)
		}
		l += w * v
	}
	return l
}

func TestContrast(t *testing.T) {
	css, err := os.ReadFile("static/wirt.css")
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`--([a-z-]+): (#[0-9A-F]{6});`).FindAllStringSubmatch(string(css), -1) {
		vars[m[1]] = m[2]
	}
	for bg, texts := range map[string][]string{
		"bg":            {"ink", "muted", "link", "link-hover", "ok", "danger"},
		"panel":         {"ink", "muted", "link", "link-hover", "ok", "danger"},
		"panel-head":    {"ink", "muted", "danger"},
		"nav-current":   {"ink"},
		"primary":       {"on-primary"},
		"primary-hover": {"on-primary"},
		"warn-bg":       {"ink", "warn", "link-hover"},
		"badge-bg":      {"warn"},
	} {
		for _, fg := range texts {
			if vars[bg] == "" || vars[fg] == "" {
				t.Fatalf("no colour %s or %s", bg, fg)
			}
			a, b := luminance(t, vars[bg]), luminance(t, vars[fg])
			if r := (math.Max(a, b) + .05) / (math.Min(a, b) + .05); r < 4.5 {
				t.Errorf("%s on %s: %.2f", fg, bg, r)
			}
		}
	}
}

func TestStatusText(t *testing.T) {
	at := func(d time.Duration) wg.Peer { return wg.Peer{LastHandshake: time.Now().Add(-d)} }
	for want, d := range map[string]deviceView{
		"Connected, 1 min ago": {Known: true, Connected: true, Peer: at(90 * time.Second)},
		"Last seen 6 h ago":    {Known: true, Peer: at(6*time.Hour + time.Minute)},
		"Never connected":      {Known: true},
		"Status unknown":       {},
	} {
		if got := d.StatusText(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestOverviewIsTheStartPage(t *testing.T) {
	h := newHarness(t, "")
	c := client(t)
	resp := h.post(t, c, "/login", url.Values{"name": {"admin"}, "password": {password}, "code": {h.code()}})
	body(t, resp)
	if l := resp.Header.Get("Location"); l != "/devices" {
		t.Errorf("login leads to %q", l)
	}
	resp, _ = c.Get(h.srv.URL + "/")
	body(t, resp)
	if l := resp.Header.Get("Location"); l != "/devices" {
		t.Errorf("/ leads to %q", l)
	}

	page := h.get(t, c, "/devices", http.StatusOK)
	wants(t, page, "No devices yet", "Add a user")
	lacks(t, page, `href="/devices/new"`)
	bob := h.user(t, "bob")
	page = h.get(t, c, "/devices", http.StatusOK)
	wants(t, page, "No devices yet", `href="/devices/new"`)

	pixel, _ := h.device(t, bob, "pixel", "home"), h.device(t, bob, "laptop", "owner")
	iphone := h.device(t, h.user(t, "alice"), "iphone", "home")
	h.connect(t, pixel, time.Minute)
	h.connect(t, iphone, time.Minute)
	page = text(h.get(t, c, "/devices", http.StatusOK))
	wants(t, page, "2 of 3 connected", "pixel bob home 10.8.0.64 Connected, 1 min ago",
		"laptop bob owner 10.8.0.128 Never connected", "iphone alice home 10.8.0.65 Connected, 1 min ago")
}

func TestUnreadableInterface(t *testing.T) {
	h := newHarness(t, "")
	c, _ := h.login(t)
	uid := h.user(t, "bob")
	d := h.device(t, uid, "pixel", "home")
	h.fake.Missing = true
	for _, p := range []string{"/devices", "/users/" + itoa(uid), "/devices/" + itoa(d.ID)} {
		page := text(h.get(t, c, p, http.StatusOK))
		wants(t, page, "Cannot read the WireGuard interface", "pixel", "Status unknown")
		lacks(t, page, "Never connected", " 0 connected", "0 of 1", "0 B")
	}
	wants(t, text(h.get(t, c, "/users", http.StatusOK)), "Cannot read the WireGuard interface", "bob 1 unknown")
}

func TestNoticeForNewConfig(t *testing.T) {
	h := newHarness(t, "")
	c, _ := h.login(t)
	d := h.device(t, h.user(t, "bob"), "tablet", "home")
	const notice = "cannot connect until it gets its new config"
	lacks(t, h.get(t, c, "/devices", http.StatusOK), notice)
	if err := h.svc.MoveDevice(context.Background(), d.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	page := h.get(t, c, "/devices", http.StatusOK)
	wants(t, text(page), "tablet of bob "+notice)
	wants(t, page, `<a href="/devices/`+itoa(d.ID)+`">Show new config`)
	h.get(t, c, "/devices/"+itoa(d.ID)+"/qr.png", http.StatusOK)
	lacks(t, h.get(t, c, "/devices", http.StatusOK), notice)
}

func TestAddDevicePage(t *testing.T) {
	h := newHarness(t, "")
	c, csrf := h.login(t)
	wants(t, h.get(t, c, "/devices/new", http.StatusOK), "No users yet")
	alice, bob := h.user(t, "alice", "home"), h.user(t, "bob")

	wants(t, h.get(t, c, "/users/"+itoa(bob), http.StatusOK), `href="/devices/new?user=`+itoa(bob)+`"`)
	page := h.get(t, c, "/devices/new?user="+itoa(bob), http.StatusOK)
	wants(t, page, `value="`+itoa(bob)+`" selected`, `value="home"`, `value="owner"`, `value="guest"`)
	wants(t, text(page), "Server LAN and the services on the server", "Reaches 10.8.0.1/32, 192.168.10.0/24", "Next free address: 10.8.0.128")

	// Changing the user keeps what was entered and offers only that user's profiles.
	page = h.get(t, c, "/devices/new?user="+itoa(alice)+"&name=phone&profile=owner", http.StatusOK)
	wants(t, page, `value="`+itoa(alice)+`" selected`, `value="phone"`, `value="home" required checked`)
	lacks(t, page, `value="owner"`, `value="guest"`)

	add := func(uid int64, name, profile string) *http.Response {
		return h.post(t, c, "/devices", url.Values{"csrf": {csrf}, "user": {itoa(uid)}, "name": {name}, "profile": {profile}})
	}
	resp := add(bob, "pixel", "owner") // a plain form, without HX-Request
	body(t, resp)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/devices/") {
		t.Fatalf("add: %d to %q", resp.StatusCode, loc)
	}
	wants(t, h.get(t, c, loc, http.StatusOK), "pixel", "qr.png", "Download config")

	resp = add(bob, "pixel", "owner")
	page = body(t, resp)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("duplicate: %d", resp.StatusCode)
	}
	wants(t, page, "already has a device named pixel", `value="`+itoa(bob)+`" selected`, `value="pixel"`, `value="owner" required checked`)

	resp = add(alice, "phone", "owner")
	page = body(t, resp)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("profile not allowed: %d", resp.StatusCode)
	}
	wants(t, page, "may only have devices in home", `value="`+itoa(alice)+`" selected`, `value="phone"`)

	resp = h.post(t, c, "/users/"+itoa(bob)+"/devices", url.Values{"csrf": {csrf}, "name": {"x"}, "profile": {"home"}})
	body(t, resp)
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("old route: %d", resp.StatusCode)
	}
}

func TestFullProfileCannotBeChosen(t *testing.T) {
	h := newHarness(t, "")
	c, _ := h.login(t)
	uid := h.user(t, "bob")
	for i := range 16 { // owner is a /28
		h.device(t, uid, "d"+strconv.Itoa(i), "owner")
	}
	page := h.get(t, c, "/devices/new?profile=owner", http.StatusOK)
	wants(t, page, `value="owner" required disabled`, `value="home" required checked`, "This profile is full.")
}

func TestConsequencesStated(t *testing.T) {
	h := newHarness(t, "")
	c, csrf := h.login(t)
	uid := h.user(t, "bob")
	d := h.device(t, uid, "pixel", "home")
	page := h.get(t, c, "/devices/"+itoa(d.ID), http.StatusOK)
	wants(t, page, "The old config stops working at once.</p>", "It needs its new config before it can connect again.",
		"It can no longer connect, and its address becomes free.", `hx-confirm="Create new keys for pixel?`, `hx-confirm="Remove pixel?`)

	userURL := "/users/" + itoa(uid)
	wants(t, h.get(t, c, userURL, http.StatusOK), "Remove the devices first: pixel.", `<button class="danger" disabled>Delete user`)
	resp := h.post(t, c, userURL+"/delete", url.Values{"csrf": {csrf}})
	if b := body(t, resp); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(b, "remove the devices first: pixel") {
		t.Errorf("direct delete: %d", resp.StatusCode)
	}

	// Rename, move and new keys still work from the page.
	for action, form := range map[string]url.Values{
		"rename": {"name": {"pixel9"}}, "move": {"profile": {"owner"}}, "renew": {},
	} {
		form.Set("csrf", csrf)
		resp := h.post(t, c, "/devices/"+itoa(d.ID)+"/"+action, form)
		body(t, resp)
		if resp.StatusCode != http.StatusSeeOther {
			t.Errorf("%s: %d", action, resp.StatusCode)
		}
	}
	got, err := h.svc.Device(context.Background(), d.ID)
	if err != nil || got.Name != "pixel9" || got.Profile != "owner" || got.PublicKey == d.PublicKey {
		t.Errorf("after the actions: %+v %v", got, err)
	}

	if err := h.svc.RemoveDevice(context.Background(), d.ID); err != nil {
		t.Fatal(err)
	}
	wants(t, h.get(t, c, userURL, http.StatusOK), `hx-confirm="Delete bob?"`, `<button class="danger">Delete user`)
}

func TestUserListConnections(t *testing.T) {
	h := newHarness(t, "")
	c, _ := h.login(t)
	uid := h.user(t, "bob")
	h.connect(t, h.device(t, uid, "a", "home"), time.Minute)
	h.connect(t, h.device(t, uid, "b", "home"), time.Minute)
	h.connect(t, h.device(t, uid, "c", "home"), time.Hour)
	h.user(t, "alice", "home")
	wants(t, text(h.get(t, c, "/users", http.StatusOK)), "bob 3 2 Any profile", "alice 0 0 home")
}

func TestProfilesPage(t *testing.T) {
	h := newHarness(t, "")
	c, _ := h.login(t)
	uid := h.user(t, "bob")
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		h.device(t, uid, n, "home")
	}
	page := h.get(t, c, "/profiles", http.StatusOK)
	wants(t, text(page), "Addresses in use 5 of 64", "Addresses in use 0 of 16")
	if n := strings.Count(page, `<rect class="cell-device p1"`); n != 5 {
		t.Errorf("%d device cells", n)
	}
	if n := strings.Count(page, "<rect "); n != 256 {
		t.Errorf("%d cells", n)
	}
	main := page[strings.Index(page, "<main"):]
	lacks(t, main, "<form", "<button", "<input", "<select")
}

func TestLargeNetworkHasNoMap(t *testing.T) {
	h := newHarnessFor(t, "", func(b []byte) []byte {
		return []byte(strings.Replace(string(b), `"10.8.0.0/24"`, `"10.8.0.0/23"`, 1))
	})
	c, _ := h.login(t)
	page := h.get(t, c, "/profiles", http.StatusOK)
	wants(t, text(page), "Addresses in use 0 of 64")
	lacks(t, page, `class="map"`, "Tunnel addresses")
}
