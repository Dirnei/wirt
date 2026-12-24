// Package devices holds Wirt's rules: users, their devices, addresses, keys, and keeping the
// WireGuard interface and the peer file in step with the database.
package devices

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/dirnei/wirt/internal/peerfile"
	"github.com/dirnei/wirt/internal/profiles"
	"github.com/dirnei/wirt/internal/store"
	"github.com/dirnei/wirt/internal/wg"
)

// UserError is a refusal the person using Wirt should read, as opposed to a failure.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

func refuse(format string, args ...any) error { return &UserError{Msg: fmt.Sprintf(format, args...)} }

// Service is the use cases. Writes are serialized, so the interface, the database and the
// peer file never see two changes interleaved.
type Service struct {
	st       *store.Store
	wg       wg.WireGuard
	cfg      *profiles.Config
	seal     *Sealer
	peerFile string
	log      *slog.Logger
	mu       sync.Mutex
}

// New returns the service.
func New(st *store.Store, w wg.WireGuard, cfg *profiles.Config, seal *Sealer, peerFile string, log *slog.Logger) *Service {
	return &Service{st: st, wg: w, cfg: cfg, seal: seal, peerFile: peerFile, log: log}
}

// Profiles returns the profiles from the file.
func (s *Service) Profiles() []profiles.Profile { return s.cfg.Profiles }

// ---- users

func cleanName(kind, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", refuse("the %s needs a name", kind)
	}
	if len(name) > 64 {
		return "", refuse("the %s name is longer than 64 characters", kind)
	}
	return name, nil
}

// CreateUser adds a user.
func (s *Service) CreateUser(ctx context.Context, name string) (int64, error) {
	name, err := cleanName("user", name)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		id, err = tx.CreateUser(name)
		return err
	})
	if errors.Is(err, store.ErrConflict) {
		return 0, refuse("a user named %s already exists", name)
	}
	return id, err
}

// RenameUser renames a user.
func (s *Service) RenameUser(ctx context.Context, id int64, name string) error {
	name, err := cleanName("user", name)
	if err != nil {
		return err
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error { return tx.RenameUser(id, name) })
	if errors.Is(err, store.ErrConflict) {
		return refuse("a user named %s already exists", name)
	}
	return err
}

// DeleteUser removes a user without devices.
func (s *Service) DeleteUser(ctx context.Context, id int64) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		ds, err := tx.UserDevices(id)
		if err != nil {
			return err
		}
		if len(ds) > 0 {
			names := make([]string, len(ds))
			for i, d := range ds {
				names[i] = d.Name
			}
			return refuse("remove the devices first: %s", strings.Join(names, ", "))
		}
		return tx.DeleteUser(id)
	})
}

// SetUserProfiles limits a user to profiles; none means any profile.
func (s *Service) SetUserProfiles(ctx context.Context, id int64, names []string) error {
	for _, n := range names {
		if _, ok := s.cfg.Profile(n); !ok {
			return refuse("there is no profile %s", n)
		}
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		if len(names) > 0 {
			ds, err := tx.UserDevices(id)
			if err != nil {
				return err
			}
			var breaking []string
			for _, d := range ds {
				if !slices.Contains(names, d.Profile) {
					breaking = append(breaking, fmt.Sprintf("%s (%s)", d.Name, d.Profile))
				}
			}
			if len(breaking) > 0 {
				return refuse("these devices are in other profiles: %s", strings.Join(breaking, ", "))
			}
		}
		return tx.SetUserProfiles(id, names)
	})
}

// Users returns all users.
func (s *Service) Users(ctx context.Context) (users []store.User, err error) {
	err = s.st.Read(ctx, func(tx *store.Tx) error { users, err = tx.Users(); return err })
	return users, err
}

// User returns one user and its devices.
func (s *Service) User(ctx context.Context, id int64) (u store.User, ds []store.Device, err error) {
	err = s.st.Read(ctx, func(tx *store.Tx) error {
		if u, err = tx.User(id); err != nil {
			return err
		}
		ds, err = tx.UserDevices(id)
		return err
	})
	return u, ds, err
}

// AllowedProfiles returns the profiles a user may have devices in.
func (s *Service) AllowedProfiles(u store.User) []profiles.Profile {
	if len(u.Profiles) == 0 {
		return s.cfg.Profiles
	}
	var out []profiles.Profile
	for _, p := range s.cfg.Profiles {
		if slices.Contains(u.Profiles, p.Name) {
			out = append(out, p)
		}
	}
	return out
}

// ---- devices

// Devices returns all devices.
func (s *Service) Devices(ctx context.Context) (ds []store.Device, err error) {
	err = s.st.Read(ctx, func(tx *store.Tx) error { ds, err = tx.Devices(); return err })
	return ds, err
}

// Device returns one device.
func (s *Service) Device(ctx context.Context, id int64) (d store.Device, err error) {
	err = s.st.Read(ctx, func(tx *store.Tx) error { d, err = tx.Device(id); return err })
	return d, err
}

func (s *Service) profileFor(tx *store.Tx, userID int64, name string) (profiles.Profile, error) {
	p, ok := s.cfg.Profile(name)
	if !ok {
		return p, refuse("there is no profile %s", name)
	}
	u, err := tx.User(userID)
	if err != nil {
		return p, err
	}
	if len(u.Profiles) > 0 && !slices.Contains(u.Profiles, name) {
		return p, refuse("%s may only have devices in %s", u.Name, strings.Join(u.Profiles, ", "))
	}
	return p, nil
}

// allocate returns the lowest free address of the profile's range.
func (s *Service) allocate(tx *store.Tx, p profiles.Profile) (netip.Addr, error) {
	ds, err := tx.Devices()
	if err != nil {
		return netip.Addr{}, err
	}
	used := map[netip.Addr]bool{}
	for _, d := range ds {
		used[d.Address] = true
	}
	net := s.cfg.Server.Network
	first := net.Addr()
	last := lastAddr(net)
	for a := p.Range.Addr(); p.Range.Contains(a); a = a.Next() {
		if a == first || a == last || used[a] || s.cfg.IsReserved(a) {
			continue
		}
		return a, nil
	}
	return netip.Addr{}, refuse("profile %s is full", p.Name)
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func newKey() (wgtypes.Key, error) { return wgtypes.GeneratePrivateKey() }

// AddDevice creates a device in profile for user, adds its peer and writes the peer file.
func (s *Service) AddDevice(ctx context.Context, userID int64, name, profile string) (store.Device, error) {
	name, err := cleanName("device", name)
	if err != nil {
		return store.Device{}, err
	}
	ctx = context.WithoutCancel(ctx) // finish even when the browser hangs up
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := newKey()
	if err != nil {
		return store.Device{}, err
	}
	var id int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		p, err := s.profileFor(tx, userID, profile)
		if err != nil {
			return err
		}
		addr, err := s.allocate(tx, p)
		if err != nil {
			return err
		}
		id, err = tx.CreateDevice(store.Device{UserID: userID, Name: name, Profile: p.Name, Address: addr,
			PublicKey: key.PublicKey().String(), PrivateKey: []byte{0}})
		if errors.Is(err, store.ErrConflict) {
			return refuse("this user already has a device named %s", name)
		}
		if err != nil {
			return err
		}
		sealed, err := s.seal.Seal(id, []byte(key.String()))
		if err != nil {
			return err
		}
		if err := tx.SetDeviceKeys(id, key.PublicKey().String(), sealed, false); err != nil {
			return err
		}
		// The peer goes on last: if it fails, the transaction rolls back and nothing is stored.
		return s.wg.UpsertPeer(key.PublicKey(), addr)
	})
	if err != nil {
		if !isUserError(err) && id != 0 {
			// The peer may be on the interface if only the commit failed.
			s.removeQuietly(key.PublicKey())
		}
		return store.Device{}, err
	}
	s.log.Info("device added", "device_id", id, "device", name, "profile", profile)
	s.writePeerFile(ctx)
	return s.Device(ctx, id)
}

// MoveDevice puts a device into another profile with a new address. Its keys stay; its
// config changes.
func (s *Service) MoveDevice(ctx context.Context, id int64, profile string) error {
	ctx = context.WithoutCancel(ctx) // finish even when the browser hangs up
	s.mu.Lock()
	defer s.mu.Unlock()
	var old store.Device
	touched := false
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		d, err := tx.Device(id)
		if err != nil {
			return err
		}
		old = d
		if d.Profile == profile {
			return nil
		}
		p, err := s.profileFor(tx, d.UserID, profile)
		if err != nil {
			return err
		}
		addr, err := s.allocate(tx, p)
		if err != nil {
			return err
		}
		if err := tx.MoveDevice(id, p.Name, addr); err != nil {
			return err
		}
		key, err := wgtypes.ParseKey(d.PublicKey)
		if err != nil {
			return err
		}
		touched = true
		return s.wg.UpsertPeer(key, addr)
	})
	if err != nil {
		if touched {
			s.restoreQuietly(old)
		}
		return err
	}
	s.log.Info("device moved", "device_id", id, "from", old.Profile, "to", profile)
	s.writePeerFile(ctx)
	return nil
}

// RenewKeys gives a device a new key pair; the old one stops working at once.
func (s *Service) RenewKeys(ctx context.Context, id int64) error {
	ctx = context.WithoutCancel(ctx) // finish even when the browser hangs up
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := newKey()
	if err != nil {
		return err
	}
	var old store.Device
	touched := false
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		d, err := tx.Device(id)
		if err != nil {
			return err
		}
		old = d
		oldKey, err := wgtypes.ParseKey(d.PublicKey)
		if err != nil {
			return err
		}
		sealed, err := s.seal.Seal(id, []byte(key.String()))
		if err != nil {
			return err
		}
		if err := tx.SetDeviceKeys(id, key.PublicKey().String(), sealed, true); err != nil {
			return err
		}
		touched = true
		if err := s.wg.UpsertPeer(key.PublicKey(), d.Address); err != nil {
			return err
		}
		return s.wg.RemovePeer(oldKey)
	})
	if err != nil {
		if touched {
			// The new key took over the address, so the old one needs it back.
			s.removeQuietly(key.PublicKey())
			s.restoreQuietly(old)
		}
		return err
	}
	s.log.Info("device keys renewed", "device_id", id)
	return s.dropFromPeerFile(ctx, "the old keys")
}

// RenameDevice renames a device.
func (s *Service) RenameDevice(ctx context.Context, id int64, name string) error {
	name, err := cleanName("device", name)
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx) // finish even when the browser hangs up
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.st.Write(ctx, func(tx *store.Tx) error { return tx.RenameDevice(id, name) })
	if errors.Is(err, store.ErrConflict) {
		return refuse("this user already has a device named %s", name)
	}
	if err == nil {
		s.writePeerFile(ctx)
	}
	return err
}

// RemoveDevice takes the device's peer off the interface and deletes the device. It is
// marked first, so an interrupted removal is finished at the next start.
func (s *Service) RemoveDevice(ctx context.Context, id int64) error {
	ctx = context.WithoutCancel(ctx) // finish even when the browser hangs up
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.Device(ctx, id)
	if err != nil {
		return err
	}
	if err := s.st.Write(ctx, func(tx *store.Tx) error { return tx.SetDeviceState(id, store.StateRemoving) }); err != nil {
		return err
	}
	key, err := wgtypes.ParseKey(d.PublicKey)
	if err != nil {
		return err
	}
	if err := s.wg.RemovePeer(key); err != nil {
		if rerr := s.st.Write(ctx, func(tx *store.Tx) error { return tx.SetDeviceState(id, store.StateActive) }); rerr != nil {
			s.log.Error("cannot mark device active again", "device_id", id, "err", rerr)
		}
		return err
	}
	// The file leaves out devices being removed, so it is right even if deleting the row fails.
	fileErr := s.dropFromPeerFile(ctx, "the device")
	if err := s.st.Write(ctx, func(tx *store.Tx) error { return tx.DeleteDevice(id) }); err != nil {
		return err
	}
	s.log.Info("device removed", "device_id", id, "device", d.Name)
	return fileErr
}

// Config returns a device's config and its download name, and records it as handed out.
func (s *Service) Config(ctx context.Context, id int64) (config, fileName string, err error) {
	d, err := s.Device(ctx, id)
	if err != nil {
		return "", "", err
	}
	p, ok := s.cfg.Profile(d.Profile)
	if !ok {
		return "", "", fmt.Errorf("device %d has unknown profile %s", id, d.Profile)
	}
	priv, err := s.seal.Open(d.ID, d.PrivateKey)
	if err != nil {
		return "", "", err
	}
	srv, err := s.wg.Device()
	if err != nil {
		return "", "", err
	}
	config = RenderConfig(ConfigInput{
		PrivateKey:      string(priv),
		Address:         d.Address,
		Profile:         p,
		ServerPublicKey: srv.PublicKey.String(),
		Endpoint:        s.cfg.Server.Endpoint,
	})
	if d.ConfigChanged {
		if err := s.st.Write(ctx, func(tx *store.Tx) error { return tx.ClearConfigChanged(id) }); err != nil {
			return "", "", err
		}
	}
	return config, ConfigFileName(d.Name), nil
}

// Status returns the interface's peers by public key.
func (s *Service) Status() (map[string]wg.Peer, error) {
	srv, err := s.wg.Device()
	if err != nil {
		return nil, err
	}
	out := make(map[string]wg.Peer, len(srv.Peers))
	for _, p := range srv.Peers {
		out[p.PublicKey.String()] = p
	}
	return out, nil
}

// Healthy checks the database and the interface.
func (s *Service) Healthy(ctx context.Context) error {
	if err := s.st.Ping(ctx); err != nil {
		return err
	}
	_, err := s.wg.Device()
	return err
}

// Reconcile runs at start: it finishes interrupted removals, makes sure every device has its
// peer, warns about peers it does not know (and leaves them alone), and writes the peer file.
func (s *Service) Reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ds, err := s.Devices(ctx)
	if err != nil {
		return err
	}
	if problems := Check(s.cfg, ds); len(problems) > 0 {
		return ProblemsError(problems)
	}
	mine := map[string]bool{}
	for _, d := range ds {
		key, err := wgtypes.ParseKey(d.PublicKey)
		if err != nil {
			return fmt.Errorf("device %d: %w", d.ID, err)
		}
		mine[d.PublicKey] = true
		if d.State == store.StateRemoving {
			if err := s.wg.RemovePeer(key); err != nil {
				return err
			}
			if err := s.st.Write(ctx, func(tx *store.Tx) error { return tx.DeleteDevice(d.ID) }); err != nil {
				return err
			}
			s.log.Info("finished an interrupted removal", "device_id", d.ID, "device", d.Name)
			continue
		}
		if err := s.wg.UpsertPeer(key, d.Address); err != nil {
			return err
		}
	}
	srv, err := s.wg.Device()
	if err != nil {
		return err
	}
	for _, p := range srv.Peers {
		if !mine[p.PublicKey.String()] {
			s.log.Warn("peer on the interface is not one of Wirt's devices; leaving it alone", "public_key", p.PublicKey.String())
		}
	}
	return s.writePeerFileErr(ctx)
}

func (s *Service) writePeerFile(ctx context.Context) {
	if err := s.writePeerFileErr(ctx); err != nil {
		s.log.Error("cannot write the peer file", "path", s.peerFile, "err", err)
	}
}

// dropFromPeerFile writes the peer file after access was taken away. Unlike after other
// changes, a failure is returned: what is still in the file gets access again when the
// interface restarts.
func (s *Service) dropFromPeerFile(ctx context.Context, what string) error {
	if err := s.writePeerFileErr(ctx); err != nil {
		s.log.Error("cannot write the peer file", "path", s.peerFile, "err", err)
		return fmt.Errorf("%s no longer has access, but is still in the peer file and gets it back when the interface restarts: %w", what, err)
	}
	return nil
}

func (s *Service) writePeerFileErr(ctx context.Context) error {
	ds, err := s.Devices(ctx)
	if err != nil {
		return err
	}
	var entries []peerfile.Entry
	for _, d := range ds {
		if d.State == store.StateActive {
			entries = append(entries, peerfile.Entry{Comment: d.UserName + "/" + d.Name, PublicKey: d.PublicKey, Address: d.Address})
		}
	}
	return peerfile.Write(s.peerFile, entries)
}

func (s *Service) removeQuietly(key wgtypes.Key) {
	if err := s.wg.RemovePeer(key); err != nil {
		s.log.Error("cannot take back a peer after a failed change", "public_key", key.String(), "err", err)
	}
}

// restoreQuietly gives a device its peer back after a failed change.
func (s *Service) restoreQuietly(d store.Device) {
	key, err := wgtypes.ParseKey(d.PublicKey)
	if err == nil {
		err = s.wg.UpsertPeer(key, d.Address)
	}
	if err != nil {
		s.log.Error("cannot restore a peer after a failed change", "public_key", d.PublicKey, "err", err)
	}
}

func isUserError(err error) bool {
	var ue *UserError
	return errors.As(err, &ue)
}

// IsUserError reports whether err is a refusal to show to the person.
func IsUserError(err error) bool { return isUserError(err) }
