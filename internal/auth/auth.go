// Package auth handles the admins' logins: bcrypt passwords, authenticator codes,
// sessions, and slowing down guessing. Users of devices do not log in.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/dirnei/wirt/internal/store"
)

// SessionTTL is how long a session lasts without use.
const SessionTTL = 12 * time.Hour

// ErrBadLogin is the one answer for a wrong name, password or code.
var ErrBadLogin = errors.New("wrong name, password or code")

// ErrBadCode means the code typed in during setup is wrong.
var ErrBadCode = errors.New("wrong code: check that the clocks of this server and the authenticator are right")

// ErrThrottled means the client failed too often and must wait.
var ErrThrottled = errors.New("too many failed logins, try again later")

// Sealer encrypts the authenticator secret at rest.
type Sealer interface {
	SealTOTP(secret []byte) ([]byte, error)
	OpenTOTP(sealed []byte) ([]byte, error)
}

// Auth is the login service.
type Auth struct {
	st       *store.Store
	seal     Sealer
	throttle *Throttle
	now      func() time.Time
	// dummy is compared against when the name is unknown, so both cases take as long.
	dummy []byte
	// checks limits how many passwords are compared at once, because bcrypt is slow on purpose.
	checks chan struct{}
}

// New returns the login service.
func New(st *store.Store, seal Sealer) *Auth {
	dummy, _ := bcrypt.GenerateFromPassword([]byte("not a password"), bcrypt.DefaultCost)
	return &Auth{st: st, seal: seal, throttle: NewThrottle(5, time.Minute, 5*time.Minute), now: time.Now, dummy: dummy, checks: make(chan struct{}, 4)}
}

// SetClock replaces the clock, for tests that need several codes.
func (a *Auth) SetClock(now func() time.Time) { a.now = now }

// HasAdmin reports whether an admin was set up.
func (a *Auth) HasAdmin(ctx context.Context) (bool, error) {
	var n int
	err := a.st.Read(ctx, func(tx *store.Tx) error {
		var err error
		n, err = tx.CountAdmins()
		return err
	})
	return n > 0, err
}

// CheckPassword refuses passwords that are too short, or too long for bcrypt.
func CheckPassword(password string) error {
	if len(password) < 12 {
		return errors.New("the password must have at least 12 characters")
	}
	if len(password) > 72 {
		return errors.New("the password must not be longer than 72 bytes")
	}
	return nil
}

// SetAdmin makes this the only admin and ends all sessions, if code is right for secret. The
// code counts as used.
func (a *Auth) SetAdmin(ctx context.Context, name, password string, secret []byte, code string) error {
	if name == "" {
		return errors.New("the admin needs a name")
	}
	if err := CheckPassword(password); err != nil {
		return err
	}
	step, ok := matchCode(secret, code, a.now())
	if !ok {
		return ErrBadCode
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	sealed, err := a.seal.SealTOTP(secret)
	if err != nil {
		return err
	}
	return a.st.Write(ctx, func(tx *store.Tx) error {
		return tx.ReplaceAdmin(store.Admin{Name: name, PasswordHash: string(hash), TOTPSecret: sealed, TOTPLastStep: step})
	})
}

// Session is a logged-in admin.
type Session struct {
	Token     string // the cookie value; only set right after login
	Admin     string
	CSRFToken string
	ExpiresAt time.Time
}

// Login checks the password and the authenticator code and starts a session. client identifies the caller for the
// throttle (its address).
func (a *Auth) Login(ctx context.Context, client, name, password, code string) (Session, error) {
	client = clientKey(client)
	if !a.throttle.Try(client) {
		return Session{}, ErrThrottled
	}
	var admin store.Admin
	err := a.st.Read(ctx, func(tx *store.Tx) error {
		var err error
		admin, err = tx.AdminByName(name)
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		if _, err := a.compare(ctx, a.dummy, password); err != nil {
			return Session{}, err
		}
		return Session{}, ErrBadLogin
	}
	if err != nil {
		return Session{}, err
	}
	ok, err := a.compare(ctx, []byte(admin.PasswordHash), password)
	if err != nil {
		return Session{}, err
	}
	if !ok {
		return Session{}, ErrBadLogin
	}
	secret, err := a.seal.OpenTOTP(admin.TOTPSecret)
	if err != nil {
		return Session{}, err
	}
	step, ok := matchCode(secret, code, a.now())
	if !ok {
		return Session{}, ErrBadLogin
	}
	token, csrf := randomToken(), randomToken()
	s := Session{Token: token, Admin: admin.Name, CSRFToken: csrf, ExpiresAt: a.now().Add(SessionTTL)}
	err = a.st.Write(ctx, func(tx *store.Tx) error {
		// Fails when the code was used already, also by a login at the same moment.
		if err := tx.UseTOTPStep(admin.ID, step); err != nil {
			return err
		}
		if err := tx.DeleteExpiredSessions(a.now()); err != nil {
			return err
		}
		return tx.CreateSession(store.Session{TokenHash: hashToken(token), AdminID: admin.ID, CSRFToken: csrf, ExpiresAt: s.ExpiresAt})
	})
	if errors.Is(err, store.ErrNotFound) {
		return Session{}, ErrBadLogin
	}
	if err != nil {
		return Session{}, err
	}
	a.throttle.Reset(client)
	return s, nil
}

// compare checks a password, waiting for its turn when many are checked at once.
func (a *Auth) compare(ctx context.Context, hash []byte, password string) (bool, error) {
	select {
	case a.checks <- struct{}{}:
		defer func() { <-a.checks }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	return bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil, nil
}

// clientKey is what the throttle counts by: the address, or for IPv6 its /64 network, which
// one client usually has to itself.
func clientKey(client string) string {
	addr, err := netip.ParseAddr(client)
	if err != nil {
		return client
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	p, _ := addr.Prefix(64)
	return p.String()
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

// maxClients is how many clients the throttle remembers before it forgets old ones.
const maxClients = 10000

// Throttle counts login attempts per client in memory. After max attempts within window
// without a success, the client is refused for lockout.
type Throttle struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	lockout time.Duration
	now     func() time.Time
	clients map[string]*attempts
}

type attempts struct {
	tries       []time.Time
	lockedUntil time.Time
}

// NewThrottle returns a throttle.
func NewThrottle(max int, window, lockout time.Duration) *Throttle {
	return &Throttle{max: max, window: window, lockout: lockout, now: time.Now, clients: map[string]*attempts{}}
}

// Try reports whether the client may try to log in, and counts the attempt. It counts before
// the password is checked, so attempts sent at the same time are all seen.
func (t *Throttle) Try(client string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	a := t.clients[client]
	if a == nil {
		if len(t.clients) >= maxClients {
			t.forgetOld(now)
		}
		a = &attempts{}
		t.clients[client] = a
	}
	if now.Before(a.lockedUntil) {
		return false
	}
	kept := a.tries[:0]
	for _, at := range a.tries {
		if now.Sub(at) < t.window {
			kept = append(kept, at)
		}
	}
	a.tries = append(kept, now)
	if len(a.tries) >= t.max {
		a.lockedUntil = now.Add(t.lockout)
		a.tries = nil
	}
	return true
}

// forgetOld drops the clients that are not refused and have no recent attempt.
func (t *Throttle) forgetOld(now time.Time) {
	for k, a := range t.clients {
		if !now.Before(a.lockedUntil) && (len(a.tries) == 0 || now.Sub(a.tries[len(a.tries)-1]) >= t.window) {
			delete(t.clients, k)
		}
	}
}

// Reset forgets a client's attempts after a successful login.
func (t *Throttle) Reset(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.clients, client)
}
