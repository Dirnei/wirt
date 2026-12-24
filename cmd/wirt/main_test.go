package main

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dirnei/wirt/internal/store"
)

func sample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "profiles-guest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "profiles.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func check(t *testing.T, profilesPath, data string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run([]string{"check-profiles", "--profiles", profilesPath, "--data", data}, nil, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCheckProfilesNoDatabase(t *testing.T) {
	data := t.TempDir()
	code, out, _ := check(t, writeFile(t, sample(t)), data)
	if code != 0 || !strings.Contains(out, "no database") {
		t.Fatalf("code %d: %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(data, store.FileName)); !os.IsNotExist(err) {
		t.Error("check-profiles created a database")
	}
}

func TestCheckProfilesInvalidFile(t *testing.T) {
	code, _, errOut := check(t, writeFile(t, []byte(`{"version": 1`)), t.TempDir())
	if code == 0 || !strings.Contains(errOut, "JSON") {
		t.Fatalf("code %d: %s", code, errOut)
	}
	code, _, errOut = check(t, filepath.Join(t.TempDir(), "missing.json"), t.TempDir())
	if code == 0 || !strings.Contains(errOut, "does not exist") {
		t.Fatalf("missing file: code %d: %s", code, errOut)
	}
}

func TestCheckProfilesDevices(t *testing.T) {
	data := t.TempDir()
	st, err := store.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = st.Write(ctx, func(tx *store.Tx) error {
		uid, err := tx.CreateUser("alice")
		if err != nil {
			return err
		}
		_, err = tx.CreateDevice(store.Device{UserID: uid, Name: "pixel", Profile: "guest",
			Address: netip.MustParseAddr("10.8.0.200"), PublicKey: "k", PrivateKey: []byte{1}})
		return err
	})
	st.Close()
	if err != nil {
		t.Fatal(err)
	}

	code, out, errOut := check(t, writeFile(t, sample(t)), data)
	if code != 0 || !strings.Contains(out, "all 1 devices fit") {
		t.Fatalf("fitting file: code %d: %s %s", code, out, errOut)
	}

	// guest's range shrunk so that .200 is outside it.
	shrunk := bytes.Replace(sample(t), []byte(`"10.8.0.192/26"`), []byte(`"10.8.0.192/29"`), 1)
	code, _, errOut = check(t, writeFile(t, shrunk), data)
	if code == 0 || !strings.Contains(errOut, "alice/pixel") || !strings.Contains(errOut, "10.8.0.200") {
		t.Fatalf("shrunk range: code %d: %s", code, errOut)
	}

	renamed := bytes.Replace(sample(t), []byte(`"name": "guest"`), []byte(`"name": "visitor"`), 1)
	code, _, errOut = check(t, writeFile(t, renamed), data)
	if code == 0 || !strings.Contains(errOut, "profile guest") {
		t.Fatalf("removed profile: code %d: %s", code, errOut)
	}

	st, _ = store.OpenExisting(data)
	defer st.Close()
	st.Read(ctx, func(tx *store.Tx) error {
		ds, _ := tx.Devices()
		if len(ds) != 1 || ds[0].Profile != "guest" {
			t.Errorf("database changed: %+v", ds)
		}
		return nil
	})
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if run([]string{"nope"}, nil, &out, &errb) != 2 {
		t.Error("unknown command should exit 2")
	}
}
