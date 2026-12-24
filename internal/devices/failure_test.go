package devices

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/dirnei/wirt/internal/store"
)

// hangUp returns a context that is cancelled as soon as the interface was changed, like a
// browser that closes the connection in the middle of a request.
func (e *env) hangUp(t *testing.T) context.Context {
	c, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	e.fake.After = cancel
	t.Cleanup(func() { e.fake.After = nil })
	return c
}

// inStep checks that the database, the interface and the peer file hold the same devices.
func (e *env) inStep(t *testing.T) {
	t.Helper()
	ds, err := e.svc.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	keys := e.peerFileKeys(t)
	if len(keys) != len(ds) || len(e.fake.Peers()) != len(ds)+2 {
		t.Errorf("%d devices, %d in the peer file, %d peers with the two foreign ones", len(ds), len(keys), len(e.fake.Peers()))
	}
	for _, d := range ds {
		if d.State != store.StateActive || !slices.Contains(keys, d.PublicKey) || e.peerAddr(d.PublicKey) != d.Address.String() {
			t.Errorf("%s is %s with %s, on the interface with %q, in the peer file: %v",
				d.Name, d.State, d.Address, e.peerAddr(d.PublicKey), slices.Contains(keys, d.PublicKey))
		}
	}
}

func (e *env) peerAddr(key string) string {
	for _, p := range e.fake.Peers() {
		if p.PublicKey.String() == key && len(p.AllowedIPs) == 1 {
			return p.AllowedIPs[0].IP.String()
		}
	}
	return ""
}

func TestChangesFinishWhenTheClientHangsUp(t *testing.T) {
	for name, change := range map[string]func(*env, context.Context, store.Device) error{
		"add": func(e *env, c context.Context, d store.Device) error {
			_, err := e.svc.AddDevice(c, d.UserID, "second", "home")
			return err
		},
		"move":   func(e *env, c context.Context, d store.Device) error { return e.svc.MoveDevice(c, d.ID, "owner") },
		"renew":  func(e *env, c context.Context, d store.Device) error { return e.svc.RenewKeys(c, d.ID) },
		"remove": func(e *env, c context.Context, d store.Device) error { return e.svc.RemoveDevice(c, d.ID) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			d := e.add(t, e.user(t, "bob"), "pixel", "home")
			if err := change(e, e.hangUp(t), d); err != nil {
				t.Errorf("not finished: %v", err)
			}
			e.inStep(t)
		})
	}
}

func TestFailedRenewalRestoresTheOldKey(t *testing.T) {
	e := newEnv(t, nil)
	d := e.add(t, e.user(t, "bob"), "pixel", "home")
	// The new key goes on, then removing the old one fails.
	e.fake.After = func() { e.fake.FailNext, e.fake.After = true, nil }
	if err := e.svc.RenewKeys(ctx, d.ID); err == nil {
		t.Fatal("renewed although the old key could not be removed")
	}
	// The kernel moved the address to the new key, so the old one must get it back.
	last := e.fake.Configs[len(e.fake.Configs)-1].Peers[0]
	if last.PublicKey.String() != d.PublicKey || last.Remove || len(last.AllowedIPs) != 1 {
		t.Errorf("the old key did not get its address back: %+v", last)
	}
	e.inStep(t)
}

func TestStalePeerFileIsReported(t *testing.T) {
	e := newEnv(t, nil)
	d := e.add(t, e.user(t, "bob"), "pixel", "home")
	// A directory in its place makes the file impossible to replace.
	if err := os.Remove(e.peerFile); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.peerFile+"/x", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RenewKeys(ctx, d.ID); err == nil {
		t.Error("renewing hides that the peer file still has the old key")
	}
	if err := e.svc.RemoveDevice(ctx, d.ID); err == nil {
		t.Error("removing hides that the peer file still has the device")
	}
}
