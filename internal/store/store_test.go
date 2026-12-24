package store

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMigrationsTwice(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	s.Close()
}

func TestOpenExistingDoesNotCreate(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenExisting(dir); !errors.Is(err, ErrNoDatabase) {
		t.Fatalf("want ErrNoDatabase, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("database was created: %v", err)
	}
}

func TestUniqueConstraints(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	var uid int64
	err = s.Write(ctx, func(tx *Tx) error {
		var err error
		uid, err = tx.CreateUser("alice")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Write(ctx, func(tx *Tx) error { _, err := tx.CreateUser("alice"); return err })
	if !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate user: want ErrConflict, got %v", err)
	}

	dev := Device{UserID: uid, Name: "pixel", Profile: "guest", Address: netip.MustParseAddr("10.8.0.192"), PublicKey: "k1", PrivateKey: []byte{1}}
	if err := s.Write(ctx, func(tx *Tx) error { _, err := tx.CreateDevice(dev); return err }); err != nil {
		t.Fatal(err)
	}
	dup := []Device{
		{UserID: uid, Name: "pixel", Profile: "guest", Address: netip.MustParseAddr("10.8.0.193"), PublicKey: "k2", PrivateKey: []byte{1}},
		{UserID: uid, Name: "other", Profile: "guest", Address: netip.MustParseAddr("10.8.0.192"), PublicKey: "k3", PrivateKey: []byte{1}},
		{UserID: uid, Name: "third", Profile: "guest", Address: netip.MustParseAddr("10.8.0.194"), PublicKey: "k1", PrivateKey: []byte{1}},
	}
	for _, d := range dup {
		err := s.Write(ctx, func(tx *Tx) error { _, err := tx.CreateDevice(d); return err })
		if !errors.Is(err, ErrConflict) {
			t.Errorf("%s: want ErrConflict, got %v", d.Name, err)
		}
	}

	var got []Device
	if err := s.Read(ctx, func(tx *Tx) error { var err error; got, err = tx.Devices(); return err }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].UserName != "alice" || got[0].Address != dev.Address || got[0].State != StateActive {
		t.Errorf("devices: %+v", got)
	}
}

func TestSessions(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now()
	err = s.Write(ctx, func(tx *Tx) error {
		id, err := tx.CreateAdmin("admin", "hash")
		if err != nil {
			return err
		}
		return tx.CreateSession(Session{TokenHash: "h", AdminID: id, CSRFToken: "c", ExpiresAt: now.Add(time.Hour)})
	})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Read(ctx, func(tx *Tx) error {
		if _, err := tx.SessionByHash("h", now); err != nil {
			return err
		}
		if _, err := tx.SessionByHash("h", now.Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
			t.Errorf("expired session found: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
