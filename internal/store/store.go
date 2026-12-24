// Package store keeps Wirt's data in SQLite.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

// FileName is the database file inside the data directory.
const FileName = "wirt.db"

// ErrNoDatabase is returned by OpenExisting when the data directory holds no database.
var ErrNoDatabase = errors.New("no database")

// ErrConflict is returned when a unique constraint rejects a write.
var ErrConflict = errors.New("already exists")

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Store is the database.
type Store struct {
	db *sql.DB
}

// Open opens or creates the database in dir and applies migrations.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// It holds password hashes and sealed keys, so only the owner may read it. SQLite gives
	// its other files the same mode.
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return open(path)
}

// OpenExisting opens the database in dir only if it exists; it never creates one.
func OpenExisting(dir string) (*Store, error) {
	path := filepath.Join(dir, FileName)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoDatabase
		}
		return nil, err
	}
	return open(path)
}

func open(path string) (*Store, error) {
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrating %s: %w", path, err)
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY)`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE name = ?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		body, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("%s: %w", name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (name) VALUES (?)`, name); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Tx is one transaction. All reads and writes go through it.
type Tx struct {
	tx *sql.Tx
}

// Read runs fn in a transaction and rolls it back afterwards.
func (s *Store) Read(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(&Tx{tx: tx})
}

// Write runs fn in a transaction and commits it if fn returns nil.
func (s *Store) Write(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(&Tx{tx: tx}); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func now() int64 { return time.Now().Unix() }

func conflict(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return conflict(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- admins and sessions

// Admin is someone who can log in.
type Admin struct {
	ID           int64
	Name         string
	PasswordHash string
	TOTPSecret   []byte // sealed
	TOTPLastStep int64  // time step of the last accepted code
}

// CountAdmins returns the number of admins.
func (t *Tx) CountAdmins() (int, error) {
	var n int
	err := t.tx.QueryRow(`SELECT count(*) FROM admins`).Scan(&n)
	return n, err
}

// ReplaceAdmin makes a the only admin and ends all sessions.
func (t *Tx) ReplaceAdmin(a Admin) error {
	if _, err := t.tx.Exec(`DELETE FROM sessions`); err != nil {
		return err
	}
	if _, err := t.tx.Exec(`DELETE FROM admins`); err != nil {
		return err
	}
	_, err := t.tx.Exec(`INSERT INTO admins (name, password_hash, totp_secret, totp_last_step, created_at) VALUES (?, ?, ?, ?, ?)`,
		a.Name, a.PasswordHash, a.TOTPSecret, a.TOTPLastStep, now())
	return err
}

// AdminByName looks up an admin by name.
func (t *Tx) AdminByName(name string) (Admin, error) {
	var a Admin
	err := t.tx.QueryRow(`SELECT id, name, password_hash, totp_secret, totp_last_step FROM admins WHERE name = ?`, name).
		Scan(&a.ID, &a.Name, &a.PasswordHash, &a.TOTPSecret, &a.TOTPLastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// UseTOTPStep records the step of an accepted code. It returns ErrNotFound when that step or a
// later one was used already, or the admin was replaced.
func (t *Tx) UseTOTPStep(adminID, step int64) error {
	return affected(t.tx.Exec(`UPDATE admins SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, adminID, step))
}

// Session is a logged-in browser.
type Session struct {
	TokenHash string
	AdminID   int64
	AdminName string
	CSRFToken string
	ExpiresAt time.Time
}

// CreateSession stores a session.
func (t *Tx) CreateSession(s Session) error {
	_, err := t.tx.Exec(`INSERT INTO sessions (token_hash, admin_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)`,
		s.TokenHash, s.AdminID, s.CSRFToken, s.ExpiresAt.Unix())
	return conflict(err)
}

// SessionByHash returns a session that has not expired.
func (t *Tx) SessionByHash(hash string, at time.Time) (Session, error) {
	var s Session
	var exp int64
	err := t.tx.QueryRow(`SELECT s.token_hash, s.admin_id, a.name, s.csrf_token, s.expires_at
		FROM sessions s JOIN admins a ON a.id = s.admin_id
		WHERE s.token_hash = ? AND s.expires_at > ?`, hash, at.Unix()).
		Scan(&s.TokenHash, &s.AdminID, &s.AdminName, &s.CSRFToken, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	s.ExpiresAt = time.Unix(exp, 0)
	return s, err
}

// ExtendSession moves a session's expiry.
func (t *Tx) ExtendSession(hash string, until time.Time) error {
	_, err := t.tx.Exec(`UPDATE sessions SET expires_at = ? WHERE token_hash = ?`, until.Unix(), hash)
	return err
}

// DeleteSession ends a session.
func (t *Tx) DeleteSession(hash string) error {
	_, err := t.tx.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hash)
	return err
}

// DeleteExpiredSessions removes sessions past their expiry.
func (t *Tx) DeleteExpiredSessions(at time.Time) error {
	_, err := t.tx.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, at.Unix())
	return err
}

// ---- users

// User is a person with devices. Users do not log in.
type User struct {
	ID       int64
	Name     string
	Profiles []string // allowed profiles; empty means any
}

// CreateUser adds a user.
func (t *Tx) CreateUser(name string) (int64, error) {
	res, err := t.tx.Exec(`INSERT INTO users (name, created_at) VALUES (?, ?)`, name, now())
	if err != nil {
		return 0, conflict(err)
	}
	return res.LastInsertId()
}

// RenameUser changes a user's name.
func (t *Tx) RenameUser(id int64, name string) error {
	return affected(t.tx.Exec(`UPDATE users SET name = ? WHERE id = ?`, name, id))
}

// DeleteUser removes a user. The caller checks for devices first.
func (t *Tx) DeleteUser(id int64) error {
	return affected(t.tx.Exec(`DELETE FROM users WHERE id = ?`, id))
}

// SetUserProfiles replaces a user's allowed profiles.
func (t *Tx) SetUserProfiles(id int64, profiles []string) error {
	if _, err := t.tx.Exec(`DELETE FROM user_profiles WHERE user_id = ?`, id); err != nil {
		return err
	}
	for _, p := range profiles {
		if _, err := t.tx.Exec(`INSERT INTO user_profiles (user_id, profile) VALUES (?, ?)`, id, p); err != nil {
			return conflict(err)
		}
	}
	return nil
}

// User returns one user.
func (t *Tx) User(id int64) (User, error) {
	var u User
	err := t.tx.QueryRow(`SELECT id, name FROM users WHERE id = ?`, id).Scan(&u.ID, &u.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	if err != nil {
		return u, err
	}
	u.Profiles, err = t.userProfiles(id)
	return u, err
}

// Users returns all users by name.
func (t *Tx) Users() ([]User, error) {
	rows, err := t.tx.Query(`SELECT id, name FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var users []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Name); err != nil {
			rows.Close()
			return nil, err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range users {
		if users[i].Profiles, err = t.userProfiles(users[i].ID); err != nil {
			return nil, err
		}
	}
	return users, nil
}

func (t *Tx) userProfiles(id int64) ([]string, error) {
	rows, err := t.tx.Query(`SELECT profile FROM user_profiles WHERE user_id = ? ORDER BY profile`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ps []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	return ps, rows.Err()
}

// ---- devices

// Device states.
const (
	StateActive   = "active"
	StateRemoving = "removing"
)

// Device is one WireGuard peer of Wirt.
type Device struct {
	ID            int64
	UserID        int64
	UserName      string
	Name          string
	Profile       string
	Address       netip.Addr
	PublicKey     string
	PrivateKey    []byte // sealed
	State         string
	ConfigChanged bool
	CreatedAt     time.Time
}

const deviceCols = `d.id, d.user_id, u.name, d.name, d.profile, d.address, d.public_key, d.private_key, d.state, d.config_changed, d.created_at`

func scanDevice(sc interface{ Scan(...any) error }) (Device, error) {
	var d Device
	var addr string
	var changed int
	var created int64
	err := sc.Scan(&d.ID, &d.UserID, &d.UserName, &d.Name, &d.Profile, &addr, &d.PublicKey, &d.PrivateKey, &d.State, &changed, &created)
	if err != nil {
		return d, err
	}
	d.Address, err = netip.ParseAddr(addr)
	d.ConfigChanged = changed != 0
	d.CreatedAt = time.Unix(created, 0)
	return d, err
}

// CreateDevice inserts a device and returns its id. PrivateKey must be sealed already, or
// empty, in which case SetDeviceKeys follows in the same transaction.
func (t *Tx) CreateDevice(d Device) (int64, error) {
	res, err := t.tx.Exec(`INSERT INTO devices (user_id, name, profile, address, public_key, private_key, state, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`,
		d.UserID, d.Name, d.Profile, d.Address.String(), d.PublicKey, d.PrivateKey, now())
	if err != nil {
		return 0, conflict(err)
	}
	return res.LastInsertId()
}

// SetDeviceKeys stores new keys for a device.
func (t *Tx) SetDeviceKeys(id int64, publicKey string, sealed []byte, changed bool) error {
	return affected(t.tx.Exec(`UPDATE devices SET public_key = ?, private_key = ?, config_changed = ? WHERE id = ?`,
		publicKey, sealed, boolInt(changed), id))
}

// MoveDevice sets a device's profile and address and marks its config changed.
func (t *Tx) MoveDevice(id int64, profile string, addr netip.Addr) error {
	return affected(t.tx.Exec(`UPDATE devices SET profile = ?, address = ?, config_changed = 1 WHERE id = ?`,
		profile, addr.String(), id))
}

// RenameDevice changes a device's name.
func (t *Tx) RenameDevice(id int64, name string) error {
	return affected(t.tx.Exec(`UPDATE devices SET name = ? WHERE id = ?`, name, id))
}

// ClearConfigChanged records that the current config was handed out.
func (t *Tx) ClearConfigChanged(id int64) error {
	return affected(t.tx.Exec(`UPDATE devices SET config_changed = 0 WHERE id = ?`, id))
}

// SetDeviceState sets a device's state.
func (t *Tx) SetDeviceState(id int64, state string) error {
	return affected(t.tx.Exec(`UPDATE devices SET state = ? WHERE id = ?`, state, id))
}

// DeleteDevice removes a device's row.
func (t *Tx) DeleteDevice(id int64) error {
	return affected(t.tx.Exec(`DELETE FROM devices WHERE id = ?`, id))
}

// Device returns one device.
func (t *Tx) Device(id int64) (Device, error) {
	d, err := scanDevice(t.tx.QueryRow(`SELECT `+deviceCols+` FROM devices d JOIN users u ON u.id = d.user_id WHERE d.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// Devices returns all devices, in any state, by user and name.
func (t *Tx) Devices() ([]Device, error) {
	return t.devices(`SELECT ` + deviceCols + ` FROM devices d JOIN users u ON u.id = d.user_id ORDER BY u.name, d.name`)
}

// UserDevices returns a user's devices.
func (t *Tx) UserDevices(userID int64) ([]Device, error) {
	return t.devices(`SELECT `+deviceCols+` FROM devices d JOIN users u ON u.id = d.user_id WHERE d.user_id = ? ORDER BY d.name`, userID)
}

func (t *Tx) devices(q string, args ...any) ([]Device, error) {
	rows, err := t.tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ds []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		ds = append(ds, d)
	}
	return ds, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
