package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/dirnei/wirt/internal/auth"
	"github.com/dirnei/wirt/internal/devices"
	"github.com/dirnei/wirt/internal/store"
)

// codeTries is how often the code may be typed before setup gives up.
const codeTries = 3

func setupAdmin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup-admin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "admin", "name to log in with")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := setupAdminErr(*name, stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "setup-admin:", err)
		return 1
	}
	return 0
}

func setupAdminErr(name string, stdin io.Reader, out io.Writer) error {
	name = strings.TrimSpace(name)
	seal, err := devices.NewSealer(os.Getenv("WIRT_SECRET_KEY"))
	if err != nil {
		return err
	}
	st, err := store.Open(env("WIRT_DATA", "/data"))
	if err != nil {
		return err
	}
	defer st.Close()
	a := auth.New(st, seal)
	ctx := context.Background()

	exists, err := a.HasAdmin(ctx)
	if err != nil {
		return err
	}
	if exists {
		fmt.Fprintln(out, "This replaces the current admin and logs out all sessions. Ctrl+C keeps everything as it is.")
	}
	in := newPrompter(stdin, out)
	password, err := in.password()
	if err != nil {
		return err
	}

	secret := auth.NewTOTPSecret()
	qr, err := devices.TerminalQR(auth.TOTPURL(name, secret))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nScan this with your authenticator app, for example Yubico Authenticator:\n\n%s\n", colored(qr))
	fmt.Fprintf(out, "Or type in this secret: %s\n\n", auth.SecretText(secret))
	for try := 1; ; try++ {
		code, err := in.line("Code the authenticator shows now: ")
		if err != nil {
			return err
		}
		err = a.SetAdmin(ctx, name, password, secret, code)
		if err == nil {
			break
		}
		if !errors.Is(err, auth.ErrBadCode) || try == codeTries {
			return fmt.Errorf("%w; nothing was changed", err)
		}
		fmt.Fprintln(out, err)
	}
	fmt.Fprintf(out, "\nDone. Log in as %s with the password and the next code; this one is used up.\n", name)
	fmt.Fprintln(out, "Clear this terminal, because the secret is still visible above.")
	return nil
}

// prompter asks on a terminal, or reads the answers line by line when there is none.
type prompter struct {
	r   *bufio.Reader
	out io.Writer
	fd  int // -1 without a terminal
}

func newPrompter(stdin io.Reader, out io.Writer) *prompter {
	p := &prompter{r: bufio.NewReader(stdin), out: out, fd: -1}
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		p.fd = int(f.Fd())
	}
	return p
}

func (p *prompter) line(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt)
	s, err := p.r.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return "", errors.New("no answer; nothing was changed")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// hidden asks without showing what is typed.
func (p *prompter) hidden(prompt string) (string, error) {
	if p.fd < 0 {
		return p.line(prompt)
	}
	fmt.Fprint(p.out, prompt)
	b, err := term.ReadPassword(p.fd)
	fmt.Fprintln(p.out)
	return string(b), err
}

func (p *prompter) password() (string, error) {
	password, err := p.hidden("New password (leave empty to generate one): ")
	if err != nil {
		return "", err
	}
	if password == "" {
		password = rand.Text()
		fmt.Fprintf(p.out, "Your password: %s\n", password)
		return password, nil
	}
	if err := auth.CheckPassword(password); err != nil {
		return "", err
	}
	if p.fd >= 0 {
		again, err := p.hidden("Again: ")
		if err != nil {
			return "", err
		}
		if again != password {
			return "", errors.New("the passwords differ; nothing was changed")
		}
	}
	return password, nil
}

// colored makes the code black on white, whatever the colours of the terminal are.
func colored(qr string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(qr, "\n"), "\n") {
		b.WriteString("\x1b[30;107m" + l + "\x1b[0m\n")
	}
	return b.String()
}
