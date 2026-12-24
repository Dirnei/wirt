package devices

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/skip2/go-qrcode"

	"github.com/dirnei/wirt/internal/profiles"
)

// ConfigInput is what a device config is made of.
type ConfigInput struct {
	PrivateKey      string
	Address         netip.Addr
	Profile         profiles.Profile
	ServerPublicKey string
	Endpoint        string
}

// RenderConfig returns the WireGuard config for a device.
func RenderConfig(in ConfigInput) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", in.PrivateKey)
	fmt.Fprintf(&b, "Address = %s/%d\n", in.Address, in.Address.BitLen())
	if len(in.Profile.DNS) > 0 {
		dns := make([]string, len(in.Profile.DNS))
		for i, d := range in.Profile.DNS {
			dns[i] = d.String()
		}
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	if in.Profile.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", in.Profile.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", in.ServerPublicKey)
	fmt.Fprintf(&b, "Endpoint = %s\n", in.Endpoint)
	allowed := make([]string, len(in.Profile.AllowedIPs))
	for i, a := range in.Profile.AllowedIPs {
		allowed[i] = a.String()
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

// TerminalQR returns text as a QR code to print in a terminal, black on white.
func TerminalQR(text string) (string, error) {
	q, err := qrcode.New(text, qrcode.Low)
	if err != nil {
		return "", err
	}
	return q.ToSmallString(true), nil
}

// ConfigFileName is the download name: wg-quick takes the interface name from the file name,
// which must match [a-zA-Z0-9_=+.-]{1,15}.
func ConfigFileName(device string) string {
	var b strings.Builder
	for _, r := range device {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("_=+.-", r):
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
	}
	name := b.String()
	if len(name) > 15 {
		name = name[:15]
	}
	if name == "" {
		name = "wirt"
	}
	return name + ".conf"
}

// QRCode returns a PNG of the config.
func QRCode(config string) ([]byte, error) {
	return qrcode.Encode(config, qrcode.Medium, 512)
}
