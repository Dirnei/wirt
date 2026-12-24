package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/dirnei/wirt/internal/devices"
	"github.com/dirnei/wirt/internal/store"
)

var ctx = context.Background()

func newAuth(t *testing.T) *Auth {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	seal, err := devices.NewSealer("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatal(err)
	}
	return New(st, seal)
}

const testPassword = "first-password-123"

var (
	testSecret = []byte("a secret of 20 bytes")
	clients    int
)

// newClient returns an address the throttle has not seen.
func newClient() string { clients++; return fmt.Sprintf("192.0.2.%d", clients) }

func setUp(t *testing.T, a *Auth) {
	t.Helper()
	if err := a.SetAdmin(ctx, "admin", testPassword, testSecret, TOTPCode(testSecret, a.now())); err != nil {
		t.Fatal(err)
	}
}

// login logs in with a code that was not used yet.
func login(a *Auth, client, name, password string) (Session, error) {
	at := a.now().Add(time.Minute)
	a.now = func() time.Time { return at }
	return a.Login(ctx, client, name, password, TOTPCode(testSecret, at))
}

func TestSetAdmin(t *testing.T) {
	a := newAuth(t)
	if has, err := a.HasAdmin(ctx); has || err != nil {
		t.Fatalf("new database: %v %v", has, err)
	}
	if _, err := login(a, "c", "admin", ""); !errors.Is(err, ErrBadLogin) {
		t.Errorf("login without an admin: %v", err)
	}
	setUp(t, a)
	old, err := login(a, "c", "admin", testPassword)
	if err != nil {
		t.Fatal(err)
	}

	secret := NewTOTPSecret()
	wrong := "000000"
	if _, hit := matchCode(secret, wrong, a.now()); hit {
		wrong = "000001"
	}
	if err := a.SetAdmin(ctx, "boss", "another-password-456", secret, wrong); !errors.Is(err, ErrBadCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if err := a.SetAdmin(ctx, "boss", "short", secret, TOTPCode(secret, a.now())); err == nil {
		t.Error("short password accepted")
	}
	if _, err := a.Lookup(ctx, old.Token); err != nil {
		t.Errorf("a failed setup ended the session: %v", err)
	}
	if _, err := login(a, "c", "admin", testPassword); err != nil {
		t.Errorf("a failed setup changed the login: %v", err)
	}

	code := TOTPCode(secret, a.now())
	if err := a.SetAdmin(ctx, "boss", "another-password-456", secret, code); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Lookup(ctx, old.Token); err == nil {
		t.Error("the old session still works")
	}
	if _, err := login(a, "c", "admin", testPassword); !errors.Is(err, ErrBadLogin) {
		t.Errorf("the old admin can still log in: %v", err)
	}
	if _, err := a.Login(ctx, "d", "boss", "another-password-456", code); !errors.Is(err, ErrBadLogin) {
		t.Errorf("the code from the setup was accepted: %v", err)
	}
	if _, err := a.Login(ctx, "d", "boss", "another-password-456", TOTPCode(secret, a.now())); err != nil {
		t.Errorf("new admin: %v", err)
	}
}

func TestCodes(t *testing.T) {
	// RFC 6238, appendix B, the last six digits.
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := TOTPCode([]byte("12345678901234567890"), time.Unix(at, 0)); got != want {
			t.Errorf("code at %d: %s, want %s", at, got, want)
		}
	}
	if got := TOTPURL("my admin", []byte("12345678901234567890")); got != "otpauth://totp/Wirt:my%20admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Wirt" {
		t.Error(got)
	}

	a := newAuth(t)
	setUp(t, a)
	at := a.now().Add(10 * time.Minute)
	a.now = func() time.Time { return at }
	try := func(code string) error {
		_, err := a.Login(ctx, newClient(), "admin", testPassword, code)
		return err
	}
	for name, code := range map[string]string{
		"empty": "", "two minutes old": TOTPCode(testSecret, at.Add(-2*time.Minute)), "too early": TOTPCode(testSecret, at.Add(2*time.Minute)),
	} {
		if err := try(code); !errors.Is(err, ErrBadLogin) {
			t.Errorf("%s: %v", name, err)
		}
	}
	code := TOTPCode(testSecret, at)
	if _, err := a.Login(ctx, newClient(), "admin", "wrong-password-123", code); !errors.Is(err, ErrBadLogin) {
		t.Errorf("wrong password: %v", err)
	}
	// The wrong password did not use the code up. Of several logins at once, one gets it.
	results := make(chan error, 8)
	for i := 0; i < cap(results); i++ {
		client := newClient()
		go func() {
			_, err := a.Login(ctx, client, "admin", testPassword, code[:3]+" "+code[3:])
			results <- err
		}()
	}
	ok := 0
	for i := 0; i < cap(results); i++ {
		if err := <-results; err == nil {
			ok++
		} else if !errors.Is(err, ErrBadLogin) {
			t.Errorf("used code: %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("one code logged in %d times", ok)
	}
	if err := try(TOTPCode(testSecret, at.Add(-30*time.Second))); !errors.Is(err, ErrBadLogin) {
		t.Errorf("a code before the used one: %v", err)
	}
}

func TestSecretIsStoredEncrypted(t *testing.T) {
	a := newAuth(t)
	setUp(t, a)
	err := a.st.Read(ctx, func(tx *store.Tx) error {
		admin, err := tx.AdminByName("admin")
		if bytes.Contains(admin.TOTPSecret, testSecret) || len(admin.TOTPSecret) <= len(testSecret) {
			t.Error("the secret is readable in the database")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	seal, _ := devices.NewSealer("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	deviceKey, _ := seal.Seal(1, testSecret)
	if _, err := seal.OpenTOTP(deviceKey); err == nil {
		t.Error("a sealed device key opens as the authenticator secret")
	}
}

func TestLoginLookupLogout(t *testing.T) {
	a := newAuth(t)
	setUp(t, a)
	_, errName := a.Login(ctx, "c", "nobody", "x", "")
	_, errPass := a.Login(ctx, "c", "admin", "x", "")
	if !errors.Is(errName, ErrBadLogin) || !errors.Is(errPass, ErrBadLogin) || errName.Error() != errPass.Error() {
		t.Fatalf("unknown name and wrong password must look the same: %v / %v", errName, errPass)
	}
	s, err := login(a, "c", "admin", "first-password-123")
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.Lookup(ctx, s.Token)
	if err != nil || got.Admin != "admin" || got.CSRFToken != s.CSRFToken {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	if err := a.Logout(ctx, s.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Lookup(ctx, s.Token); err == nil {
		t.Error("session valid after logout")
	}
}

func TestSessionExpires(t *testing.T) {
	a := newAuth(t)
	setUp(t, a)
	s, _ := login(a, "c", "admin", "first-password-123")
	later := a.now().Add(SessionTTL + time.Minute)
	a.now = func() time.Time { return later }
	if _, err := a.Lookup(ctx, s.Token); err == nil {
		t.Error("expired session accepted")
	}
}

func TestThrottle(t *testing.T) {
	a := newAuth(t)
	setUp(t, a)
	for i := 0; i < 5; i++ {
		a.Login(ctx, "1.2.3.4", "admin", "wrong", "")
	}
	if _, err := login(a, "1.2.3.4", "admin", "first-password-123"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("sixth attempt: want ErrThrottled, got %v", err)
	}
	if _, err := login(a, "5.6.7.8", "admin", "first-password-123"); err != nil {
		t.Errorf("other client throttled: %v", err)
	}
	a.throttle.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if _, err := login(a, "1.2.3.4", "admin", "first-password-123"); err != nil {
		t.Errorf("after lockout: %v", err)
	}
}

func TestThrottleCountsParallelAttempts(t *testing.T) {
	a := newAuth(t)
	setUp(t, a)
	results := make(chan error, 40)
	for i := 0; i < cap(results); i++ {
		go func() {
			_, err := a.Login(ctx, "1.2.3.4", "admin", "wrong", "")
			results <- err
		}()
	}
	tried := 0
	for i := 0; i < cap(results); i++ {
		if errors.Is(<-results, ErrBadLogin) {
			tried++
		}
	}
	if tried != 5 {
		t.Errorf("%d passwords tried at once, want 5", tried)
	}
}

func TestThrottleTreatsAnIPv6NetworkAsOneClient(t *testing.T) {
	a := newAuth(t)
	setUp(t, a)
	for i := 1; i <= 5; i++ {
		a.Login(ctx, fmt.Sprintf("2001:db8:1:2::%d", i), "admin", "wrong", "")
	}
	if _, err := login(a, "2001:db8:1:2:ffff::9", "admin", "first-password-123"); !errors.Is(err, ErrThrottled) {
		t.Errorf("another address of the network: want ErrThrottled, got %v", err)
	}
	if _, err := login(a, "2001:db8:1:3::1", "admin", "first-password-123"); err != nil {
		t.Errorf("another network throttled: %v", err)
	}
}

func TestThrottleForgetsOldClients(t *testing.T) {
	th := NewThrottle(5, time.Minute, 5*time.Minute)
	for i := 0; i < maxClients+1; i++ {
		th.Try(fmt.Sprint("old", i))
	}
	th.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	th.Try("new")
	if n := len(th.clients); n > 10 {
		t.Errorf("%d clients kept", n)
	}
}
