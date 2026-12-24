package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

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
	return New(st)
}

func TestBootstrap(t *testing.T) {
	a := newAuth(t)
	if _, err := a.Bootstrap(ctx, "admin", ""); err == nil {
		t.Fatal("first start without password accepted")
	}
	created, err := a.Bootstrap(ctx, "admin", "first-password-123")
	if err != nil || !created {
		t.Fatalf("bootstrap: %v %v", created, err)
	}
	created, err = a.Bootstrap(ctx, "admin", "another-password-456")
	if err != nil || created {
		t.Fatalf("second bootstrap: %v %v", created, err)
	}
	if _, err := a.Login(ctx, "c", "admin", "another-password-456"); !errors.Is(err, ErrBadLogin) {
		t.Error("password changed by a later start")
	}
	if _, err := a.Login(ctx, "c", "admin", "first-password-123"); err != nil {
		t.Errorf("login: %v", err)
	}
}

func TestLoginLookupLogout(t *testing.T) {
	a := newAuth(t)
	a.Bootstrap(ctx, "admin", "first-password-123")
	_, errName := a.Login(ctx, "c", "nobody", "x")
	_, errPass := a.Login(ctx, "c", "admin", "x")
	if !errors.Is(errName, ErrBadLogin) || !errors.Is(errPass, ErrBadLogin) || errName.Error() != errPass.Error() {
		t.Fatalf("unknown name and wrong password must look the same: %v / %v", errName, errPass)
	}
	s, err := a.Login(ctx, "c", "admin", "first-password-123")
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
	a.Bootstrap(ctx, "admin", "first-password-123")
	s, _ := a.Login(ctx, "c", "admin", "first-password-123")
	a.now = func() time.Time { return time.Now().Add(SessionTTL + time.Minute) }
	if _, err := a.Lookup(ctx, s.Token); err == nil {
		t.Error("expired session accepted")
	}
}

func TestThrottle(t *testing.T) {
	a := newAuth(t)
	a.Bootstrap(ctx, "admin", "first-password-123")
	for i := 0; i < 5; i++ {
		a.Login(ctx, "1.2.3.4", "admin", "wrong")
	}
	if _, err := a.Login(ctx, "1.2.3.4", "admin", "first-password-123"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("sixth attempt: want ErrThrottled, got %v", err)
	}
	if _, err := a.Login(ctx, "5.6.7.8", "admin", "first-password-123"); err != nil {
		t.Errorf("other client throttled: %v", err)
	}
	a.throttle.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if _, err := a.Login(ctx, "1.2.3.4", "admin", "first-password-123"); err != nil {
		t.Errorf("after lockout: %v", err)
	}
}

func TestThrottleCountsParallelAttempts(t *testing.T) {
	a := newAuth(t)
	a.Bootstrap(ctx, "admin", "first-password-123")
	results := make(chan error, 40)
	for i := 0; i < cap(results); i++ {
		go func() {
			_, err := a.Login(ctx, "1.2.3.4", "admin", "wrong")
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
	a.Bootstrap(ctx, "admin", "first-password-123")
	for i := 1; i <= 5; i++ {
		a.Login(ctx, fmt.Sprintf("2001:db8:1:2::%d", i), "admin", "wrong")
	}
	if _, err := a.Login(ctx, "2001:db8:1:2:ffff::9", "admin", "first-password-123"); !errors.Is(err, ErrThrottled) {
		t.Errorf("another address of the network: want ErrThrottled, got %v", err)
	}
	if _, err := a.Login(ctx, "2001:db8:1:3::1", "admin", "first-password-123"); err != nil {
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
