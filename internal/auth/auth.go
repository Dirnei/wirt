// Package auth handles the admins' logins: bcrypt passwords, sessions, and slowing down
// password guessing. Users of devices do not log in.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/dirnei/wirt/internal/store"
)

// SessionTTL is how long a session lasts without use.
const SessionTTL = 12 * time.Hour

// ErrBadLogin is the one answer for an unknown name and a wrong password.
var ErrBadLogin = errors.New("wrong name or password")

// ErrThrottled means the client failed too often and must wait.
var ErrThrottled = errors.New("too many failed logins, try again later")

// Auth is the login service.
type Auth struct {
	st       *store.Store
	throttle *Throttle
	now      func() time.Time
	// dummy is compared against when the name is unknown, so both cases take as long.
	dummy []byte
}

// New returns the login service.
func New(st *store.Store) *Auth {
	dummy, _ := bcrypt.GenerateFromPassword([]byte("not a password"), bcrypt.DefaultCost)
	return &Auth{st: st, throttle: NewThrottle(5, time.Minute, 5*time.Minute), now: time.Now, dummy: dummy}
}

// Bootstrap creates the first admin when there is none. It needs a password then.
func (a *Auth) Bootstrap(ctx context.Context, name, password string) (created bool, err error) {
	err = a.st.Write(ctx, func(tx *store.Tx) error {
		n, err := tx.CountAdmins()
		if err != nil || n > 0 {
			return err
		}
		if password == "" {
			return errors.New("no admin exists yet: set WIRT_ADMIN_PASSWORD for the first start")
		}
		if len(password) < 12 {
			return errors.New("WIRT_ADMIN_PASSWORD must have at least 12 characters")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		_, err = tx.CreateAdmin(name, string(hash))
		created = err == nil
		return err
	})
	return created, err
}

// Session is a logged-in admin.
type Session struct {
	Token     string // the cookie value; only set right after login
	Admin     string
	CSRFToken string
	ExpiresAt time.Time
}

// Login checks the password and starts a session. client identifies the caller for the
// throttle (its address).
func (a *Auth) Login(ctx context.Context, client, name, password string) (Session, error) {
	if !a.throttle.Allow(client) {
		return Session{}, ErrThrottled
	}
	var admin store.Admin
	err := a.st.Read(ctx, func(tx *store.Tx) error {
		var err error
		admin, err = tx.AdminByName(name)
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		bcrypt.CompareHashAndPassword(a.dummy, []byte(password))
		a.throttle.Fail(client)
		return Session{}, ErrBadLogin
	}
	if err != nil {
		return Session{}, err
	}
	if bcrypt.CompareHashAndPassword([]byte(admin.PasswordHash), []byte(password)) != nil {
		a.throttle.Fail(client)
		return Session{}, ErrBadLogin
	}
	a.throttle.Reset(client)
	token, csrf := randomToken(), randomToken()
	s := Session{Token: token, Admin: admin.Name, CSRFToken: csrf, ExpiresAt: a.now().Add(SessionTTL)}
	err = a.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.DeleteExpiredSessions(a.now()); err != nil {
			return err
		}
		return tx.CreateSession(store.Session{TokenHash: hashToken(token), AdminID: admin.ID, CSRFToken: csrf, ExpiresAt: s.ExpiresAt})
	})
	return s, err
}

// Lookup returns the session for a cookie value and moves its expiry forward.
func (a *Auth) Lookup(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, store.ErrNotFound
	}
	h := hashToken(token)
	var s store.Session
	now := a.now()
	err := a.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		if s, err = tx.SessionByHash(h, now); err != nil {
			return err
		}
		// Extend at most every few minutes, not on every request.
		if s.ExpiresAt.Sub(now) < SessionTTL-5*time.Minute {
			s.ExpiresAt = now.Add(SessionTTL)
			return tx.ExtendSession(h, s.ExpiresAt)
		}
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	return Session{Admin: s.AdminName, CSRFToken: s.CSRFToken, ExpiresAt: s.ExpiresAt}, nil
}

// Logout ends a session.
func (a *Auth) Logout(ctx context.Context, token string) error {
	return a.st.Write(ctx, func(tx *store.Tx) error { return tx.DeleteSession(hashToken(token)) })
}

// SameToken compares two secrets in constant time.
func SameToken(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// Throttle counts failed logins per client in memory. After max failures within window, the
// client is refused for lockout.
type Throttle struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	lockout time.Duration
	now     func() time.Time
	clients map[string]*attempts
}

type attempts struct {
	fails       []time.Time
	lockedUntil time.Time
}

// NewThrottle returns a throttle.
func NewThrottle(max int, window, lockout time.Duration) *Throttle {
	return &Throttle{max: max, window: window, lockout: lockout, now: time.Now, clients: map[string]*attempts{}}
}

// Allow reports whether the client may try to log in.
func (t *Throttle) Allow(client string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.clients[client]
	return a == nil || !t.now().Before(a.lockedUntil)
}

// Fail records a failed login.
func (t *Throttle) Fail(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	a := t.clients[client]
	if a == nil {
		a = &attempts{}
		t.clients[client] = a
	}
	kept := a.fails[:0]
	for _, f := range a.fails {
		if now.Sub(f) < t.window {
			kept = append(kept, f)
		}
	}
	a.fails = append(kept, now)
	if len(a.fails) >= t.max {
		a.lockedUntil = now.Add(t.lockout)
		a.fails = nil
	}
	if len(t.clients) > 10000 { // keep memory bounded
		for k, v := range t.clients {
			if now.After(v.lockedUntil) && len(v.fails) == 0 {
				delete(t.clients, k)
			}
		}
	}
}

// Reset forgets a client's failures after a successful login.
func (t *Throttle) Reset(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.clients, client)
}
