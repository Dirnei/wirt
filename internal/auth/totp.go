package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Codes are what authenticator apps make by default: RFC 6238 with SHA-1, 6 digits, 30 seconds.
const totpPeriod = 30

// NewTOTPSecret returns a random secret for an authenticator.
func NewTOTPSecret() []byte {
	b := make([]byte, 20)
	rand.Read(b) // never fails
	return b
}

// SecretText is the secret as people type it into an authenticator.
func SecretText(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// TOTPURL is what the QR code for an authenticator holds.
func TOTPURL(name string, secret []byte) string {
	return "otpauth://totp/Wirt:" + url.PathEscape(name) + "?secret=" + SecretText(secret) + "&issuer=Wirt"
}

// TOTPCode returns the code for a secret at a time.
func TOTPCode(secret []byte, at time.Time) string { return codeAt(secret, step(at)) }

func step(at time.Time) int64 { return at.Unix() / totpPeriod }

func codeAt(secret []byte, step int64) string {
	m := hmac.New(sha1.New, secret)
	binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}

// matchCode returns the step a code belongs to. The steps before and after the current one
// count too, for clocks that are slightly off.
func matchCode(secret []byte, code string, at time.Time) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	now, found, ok := step(at), int64(0), false
	for s := now - 1; s <= now+1; s++ {
		if SameToken(code, codeAt(secret, s)) {
			found, ok = s, true
		}
	}
	return found, ok
}
