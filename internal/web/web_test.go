package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dirnei/wirt/internal/auth"
	"github.com/dirnei/wirt/internal/devices"
	"github.com/dirnei/wirt/internal/profiles"
	"github.com/dirnei/wirt/internal/store"
	"github.com/dirnei/wirt/internal/wg"
)

const (
	password = "admin-password-123"
	apiToken = "api-token-for-tests"
)

type harness struct {
	srv  *httptest.Server
	svc  *devices.Service
	fake *wg.Fake
	// clock is how many seconds the login service is ahead, so every login gets a fresh code.
	clock *atomic.Int64
}

var totpSecret = []byte("a secret of 20 bytes")

func (h *harness) now() time.Time { return time.Now().Add(time.Duration(h.clock.Load()) * time.Second) }

// code returns an authenticator code that was not used yet.
func (h *harness) code() string {
	h.clock.Add(60)
	return auth.TOTPCode(totpSecret, h.now())
}

func newHarness(t *testing.T, token string) *harness {
	t.Helper()
	return newHarnessFor(t, token, func(b []byte) []byte { return b })
}

// newHarnessFor runs Wirt on the sample profiles file after edit changed it.
func newHarnessFor(t *testing.T, token string, edit func([]byte) []byte) *harness {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "profiles-guest.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := profiles.Parse(edit(data))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	seal, _ := devices.NewSealer("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	fake := wg.NewFake("wg0")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := devices.New(st, wg.New(fake, "wg0"), cfg, seal, filepath.Join(dir, "peers.conf"), log)
	a := auth.New(st, seal)
	h := &harness{svc: svc, fake: fake, clock: new(atomic.Int64)}
	a.SetClock(h.now)
	if err := a.SetAdmin(context.Background(), "admin", password, totpSecret, h.code()); err != nil {
		t.Fatal(err)
	}
	s, err := New(svc, a, Options{APIToken: token, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(s.Handler())
	t.Cleanup(h.srv.Close)
	return h
}

func client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// login logs in and returns the client and the CSRF token.
func (h *harness) login(t *testing.T) (*http.Client, string) {
	t.Helper()
	c := client(t)
	resp, err := c.PostForm(h.srv.URL+"/login", url.Values{"name": {"admin"}, "password": {password}, "code": {h.code()}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d %s", resp.StatusCode, body(t, resp))
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == CookieName && (!ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode) {
			t.Errorf("cookie not HttpOnly/SameSite=Strict: %+v", ck)
		}
	}
	resp.Body.Close()
	page := h.get(t, c, "/users", http.StatusOK)
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token on the page")
	}
	return c, m[1]
}

func (h *harness) get(t *testing.T, c *http.Client, path string, want int) string {
	t.Helper()
	resp, err := c.Get(h.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	b := body(t, resp)
	if resp.StatusCode != want {
		t.Fatalf("GET %s: %d, want %d: %s", path, resp.StatusCode, want, b)
	}
	return b
}

func (h *harness) post(t *testing.T, c *http.Client, path string, form url.Values) *http.Response {
	t.Helper()
	resp, err := c.PostForm(h.srv.URL+path, form)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestNotLoggedIn(t *testing.T) {
	h := newHarness(t, apiToken)
	resp, err := client(t).Get(h.srv.URL + "/users")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("got %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !strings.Contains(h.get(t, client(t), "/login", http.StatusOK), `type="password"`) {
		t.Error("no login form")
	}
}

func TestWrongPasswordSameMessage(t *testing.T) {
	h := newHarness(t, apiToken)
	c := client(t)
	a := body(t, h.post(t, c, "/login", url.Values{"name": {"admin"}, "password": {"nope"}}))
	b := body(t, h.post(t, c, "/login", url.Values{"name": {"nobody"}, "password": {"nope"}}))
	msg := auth.ErrBadLogin.Error()
	if !strings.Contains(a, msg) || !strings.Contains(b, msg) {
		t.Error("message missing")
	}
}

func TestThrottledLogin(t *testing.T) {
	h := newHarness(t, apiToken)
	c := client(t)
	for i := 0; i < 5; i++ {
		body(t, h.post(t, c, "/login", url.Values{"name": {"admin"}, "password": {"nope"}}))
	}
	resp := h.post(t, c, "/login", url.Values{"name": {"admin"}, "password": {password}, "code": {h.code()}})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("sixth login: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestPagesAndFlow(t *testing.T) {
	h := newHarness(t, apiToken)
	c, csrf := h.login(t)

	resp := h.post(t, c, "/users", url.Values{"csrf": {csrf}, "name": {"bob"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create user: %d %s", resp.StatusCode, body(t, resp))
	}
	userURL := resp.Header.Get("Location")
	resp.Body.Close()
	if !strings.Contains(h.get(t, c, "/users", http.StatusOK), "bob") {
		t.Error("users page lacks bob")
	}
	if !strings.Contains(h.get(t, c, userURL, http.StatusOK), "Add device") {
		t.Error("user page lacks the link to add a device")
	}

	resp = h.post(t, c, "/devices", url.Values{"csrf": {csrf}, "user": {strings.TrimPrefix(userURL, "/users/")}, "name": {"pixel"}, "profile": {"home"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("add device: %d %s", resp.StatusCode, body(t, resp))
	}
	devURL := resp.Header.Get("Location")
	resp.Body.Close()
	page := h.get(t, c, devURL, http.StatusOK)
	for _, want := range []string{"pixel", "10.8.0.64", "qr.png", "Download"} {
		if !strings.Contains(page, want) {
			t.Errorf("device page lacks %q", want)
		}
	}

	resp, _ = c.Get(h.srv.URL + devURL + "/config")
	cfg := body(t, resp)
	if !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="pixel.conf"`) || !strings.Contains(cfg, "PrivateKey = ") || !strings.Contains(cfg, "Endpoint = 203.0.113.10:51820") {
		t.Errorf("config download: %q\n%s", resp.Header.Get("Content-Disposition"), cfg)
	}
	resp, _ = c.Get(h.srv.URL + devURL + "/qr.png")
	if resp.Header.Get("Content-Type") != "image/png" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("qr: %v", resp.Header)
	}
	body(t, resp)

	if !strings.Contains(h.get(t, c, "/profiles", http.StatusOK), "10.8.0.192/26") {
		t.Error("profiles page lacks guest's range")
	}

	// A refusal comes back on the page as an error, not as a crash.
	resp = h.post(t, c, "/devices", url.Values{"csrf": {csrf}, "user": {strings.TrimPrefix(userURL, "/users/")}, "name": {"pixel"}, "profile": {"home"}})
	if b := body(t, resp); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(b, "already has a device") {
		t.Errorf("duplicate device: %d", resp.StatusCode)
	}

	resp = h.post(t, c, devURL+"/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	resp.Body.Close()
	h.get(t, c, devURL, http.StatusNotFound)
}

func TestCSRF(t *testing.T) {
	h := newHarness(t, apiToken)
	c, csrf := h.login(t)
	h.post(t, c, "/users", url.Values{"csrf": {csrf}, "name": {"bob"}}).Body.Close()
	users, _ := h.svc.Users(context.Background())
	d, err := h.svc.AddDevice(context.Background(), users[0].ID, "pixel", "home")
	if err != nil {
		t.Fatal(err)
	}
	// What a page on another site could make the browser send: the cookie, but no token.
	for _, form := range []url.Values{{}, {"csrf": {"forged"}}} {
		resp := h.post(t, c, "/devices/"+itoa(d.ID)+"/delete", form)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("forged delete: %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	if _, err := h.svc.Device(context.Background(), d.ID); err != nil {
		t.Error("device deleted by a forged request")
	}
	// htmx sends the token as a header.
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/devices/"+itoa(d.ID)+"/delete", nil)
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("HX-Request", "true")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("HX-Redirect") == "" {
		t.Errorf("htmx delete: %d %v", resp.StatusCode, resp.Header)
	}
	resp.Body.Close()
}

func TestLogout(t *testing.T) {
	h := newHarness(t, apiToken)
	c, csrf := h.login(t)
	u, _ := url.Parse(h.srv.URL)
	old := c.Jar.Cookies(u)
	h.post(t, c, "/logout", url.Values{"csrf": {csrf}}).Body.Close()
	c2 := client(t)
	c2.Jar.SetCookies(u, old)
	resp, _ := c2.Get(h.srv.URL + "/users")
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("old cookie still logged in: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func apiGet(t *testing.T, h *harness, path, token string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body(t, resp)
}

func TestAPI(t *testing.T) {
	h := newHarness(t, apiToken)
	ctx := context.Background()
	uid, _ := h.svc.CreateUser(ctx, "alice")
	d, err := h.svc.AddDevice(ctx, uid, "pixel", "guest")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, _ := h.svc.Config(ctx, d.ID)
	priv := strings.TrimPrefix(strings.Split(cfg, "\n")[1], "PrivateKey = ")

	for _, path := range []string{"/api/v1/users", "/api/v1/devices", "/api/v1/devices/" + itoa(d.ID), "/api/v1/profiles"} {
		resp, b := apiGet(t, h, path, apiToken)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %s", path, resp.StatusCode, b)
		}
		if strings.Contains(b, priv) || strings.Contains(b, "PrivateKey") || strings.Contains(b, "[Interface]") {
			t.Errorf("%s leaks a private key or config", path)
		}
	}
	_, b := apiGet(t, h, "/api/v1/devices", apiToken)
	var devs []apiDevice
	if err := json.Unmarshal([]byte(b), &devs); err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].Name != "pixel" || devs[0].User != "alice" || devs[0].Profile != "guest" || devs[0].Address != "10.8.0.192" {
		t.Errorf("devices: %+v", devs)
	}

	for _, tok := range []string{"", "wrong"} {
		if resp, _ := apiGet(t, h, "/api/v1/devices", tok); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("token %q: %d", tok, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/api/v1/devices", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST to the API: %d", resp.StatusCode)
	}
	resp.Body.Close()

	none := newHarness(t, "")
	if resp, _ := apiGet(t, none, "/api/v1/devices", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token configured: %d", resp.StatusCode)
	}
}

func TestHealthz(t *testing.T) {
	h := newHarness(t, apiToken)
	if resp, _ := apiGet(t, h, "/healthz", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("healthz: %d", resp.StatusCode)
	}
	h.fake.Missing = true
	if resp, _ := apiGet(t, h, "/healthz", ""); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("healthz without interface: %d", resp.StatusCode)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestLargeBodyIsNotRead(t *testing.T) {
	h := newHarness(t, "")
	form := url.Values{"pad": {strings.Repeat("x", 1<<20)}, "name": {"admin"}, "password": {password}, "code": {h.code()}}
	resp := h.post(t, client(t), "/login", form)
	resp.Body.Close()
	if resp.StatusCode == http.StatusSeeOther {
		t.Error("a login form of 1 MB was read")
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := newHarness(t, "")
	resp, err := client(t).Get(h.srv.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("policy lacks %s: %s", want, csp)
		}
	}
	if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Errorf("Cross-Origin-Resource-Policy: %q", got)
	}
}

func TestLoginPageWithoutAdmin(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	seal, _ := devices.NewSealer("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	s, err := New(nil, auth.New(st, seal), Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*http.Request{
		httptest.NewRequest("GET", "/login", nil),
		httptest.NewRequest("POST", "/login?name=admin&password=&code=000000", nil),
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		if !strings.Contains(rec.Body.String(), "wirt setup-admin") || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: %d, does not say how to set up the admin", r.Method, rec.Code)
		}
	}
	if page := newHarness(t, "").get(t, client(t), "", http.StatusSeeOther); strings.Contains(page, "setup-admin") {
		t.Error("notice shown although there is an admin")
	}
}
