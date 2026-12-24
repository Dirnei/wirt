package main

import (
	"bufio"
	"context"
	"encoding/base32"
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dirnei/wirt/internal/auth"
	"github.com/dirnei/wirt/internal/devices"
	"github.com/dirnei/wirt/internal/store"
)

const testKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

// setup answers the command's questions like a person with an authenticator. wrong is how many
// wrong codes come first.
func setup(t *testing.T, password string, wrong int, args ...string) (code int, output string, secret []byte) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int)
	go func() {
		c := run(append([]string{"setup-admin"}, args...), inR, outW, outW)
		outW.Close()
		inR.Close()
		done <- c
	}()
	go fmt.Fprintln(inW, password)
	var all strings.Builder
	lines := bufio.NewScanner(outR)
	for lines.Scan() {
		all.WriteString(lines.Text() + "\n")
		if m := regexp.MustCompile(`secret: ([A-Z2-7]+)$`).FindStringSubmatch(lines.Text()); m != nil {
			secret, _ = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(m[1])
			go func() {
				for i := 0; i < wrong; i++ {
					fmt.Fprintln(inW, "12345")
				}
				fmt.Fprintln(inW, auth.TOTPCode(secret, time.Now()))
			}()
		}
	}
	return <-done, all.String(), secret
}

func canLogIn(t *testing.T, data, name, password string, secret []byte) bool {
	t.Helper()
	st, err := store.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	seal, _ := devices.NewSealer(testKey)
	a := auth.New(st, seal)
	next := time.Now().Add(time.Minute)
	a.SetClock(func() time.Time { return next })
	_, err = a.Login(context.Background(), "c", name, password, auth.TOTPCode(secret, next))
	return err == nil
}

func TestSetupAdmin(t *testing.T) {
	data := t.TempDir()
	t.Setenv("WIRT_DATA", data)
	t.Setenv("WIRT_SECRET_KEY", testKey)

	code, out, first := setup(t, "chosen-password-1", 1)
	if code != 0 || !canLogIn(t, data, "admin", "chosen-password-1", first) {
		t.Fatalf("chosen password, second try: %d\n%s", code, out)
	}
	if strings.Contains(out, "chosen-password-1") || strings.Contains(out, "replaces") {
		t.Errorf("first setup:\n%s", out)
	}

	// Neither a wrong code nor a short password touches the admin.
	if code, out, _ := setup(t, "another-password-2", codeTries); code != 1 || !strings.Contains(out, "nothing was changed") {
		t.Errorf("wrong codes: %d\n%s", code, out)
	}
	if code, out, _ := setup(t, "short", 0); code != 1 || !strings.Contains(out, "12 characters") {
		t.Errorf("short password: %d\n%s", code, out)
	}
	if !hasAdmin(t, data, "admin") {
		t.Error("a failed setup changed the admin")
	}

	code, out, second := setup(t, "", 0, "--name", "boss")
	m := regexp.MustCompile(`Your password: (\S{20,})`).FindStringSubmatch(out)
	if code != 0 || m == nil || !strings.Contains(out, "replaces the current admin") {
		t.Fatalf("generated password: %d\n%s", code, out)
	}
	if !canLogIn(t, data, "boss", m[1], second) || hasAdmin(t, data, "admin") {
		t.Error("the new admin did not replace the old one")
	}
}

func hasAdmin(t *testing.T, data, name string) bool {
	t.Helper()
	st, err := store.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	return st.Read(context.Background(), func(tx *store.Tx) error { _, err := tx.AdminByName(name); return err }) == nil
}

func TestSetupAdminNeedsTheKey(t *testing.T) {
	t.Setenv("WIRT_DATA", t.TempDir())
	t.Setenv("WIRT_SECRET_KEY", "")
	if code, out, _ := setup(t, "chosen-password-1", 0); code != 1 || !strings.Contains(out, "WIRT_SECRET_KEY") {
		t.Errorf("%d %s", code, out)
	}
}
