package devices

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

// Sealer encrypts device private keys at rest with AES-256-GCM. The device id is the
// additional data, so a sealed key copied onto another device's row does not open. The admin's
// authenticator secret has its own label for the same reason.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer takes the key from WIRT_SECRET_KEY: 32 bytes, standard base64.
func NewSealer(b64 string) (*Sealer, error) {
	if b64 == "" {
		return nil, errors.New("WIRT_SECRET_KEY is not set")
	}
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("WIRT_SECRET_KEY is not base64: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("WIRT_SECRET_KEY must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

func ad(id int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(id))
	return b
}

var totpLabel = []byte("admin totp")

// SealTOTP encrypts the admin's authenticator secret.
func (s *Sealer) SealTOTP(secret []byte) ([]byte, error) { return s.sealWith(totpLabel, secret) }

// OpenTOTP decrypts the admin's authenticator secret.
func (s *Sealer) OpenTOTP(sealed []byte) ([]byte, error) { return s.openWith(totpLabel, sealed) }

// Seal encrypts plaintext for device id.
func (s *Sealer) Seal(id int64, plaintext []byte) ([]byte, error) {
	return s.sealWith(ad(id), plaintext)
}

// Open decrypts a sealed key of device id.
func (s *Sealer) Open(id int64, sealed []byte) ([]byte, error) { return s.openWith(ad(id), sealed) }

// sealWith returns nonce || ciphertext.
func (s *Sealer) sealWith(data, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, data), nil
}

func (s *Sealer) openWith(data, sealed []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("sealed key too short")
	}
	out, err := s.aead.Open(nil, sealed[:n], sealed[n:], data)
	if err != nil {
		return nil, errors.New("cannot open the key: wrong WIRT_SECRET_KEY or damaged data")
	}
	return out, nil
}
