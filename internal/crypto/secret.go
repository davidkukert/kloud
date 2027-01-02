package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const (
	accessKeyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	secretKeyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+"
	base62Alphabet    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// Cipher performs AES-256-GCM authenticated encryption for secrets stored at rest.
type Cipher struct {
	aead        cipher.AEAD
	fingerprint string
}

// NewCipher derives a 256-bit AES key using SHA-256 from keyMaterial.
func NewCipher(keyMaterial string) (*Cipher, error) {
	if keyMaterial == "" {
		return nil, errors.New("encryption key material must not be empty")
	}
	sum := sha256.Sum256([]byte(keyMaterial))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm aead: %w", err)
	}
	mac := hmac.New(sha256.New, sum[:])
	mac.Write([]byte("kloud-master-key-fingerprint-v1"))
	fp := hex.EncodeToString(mac.Sum(nil))
	return &Cipher{aead: aead, fingerprint: fp}, nil
}

// Fingerprint returns a deterministic non-reversible HMAC-SHA256 identifier of the master key.
func (c *Cipher) Fingerprint() string {
	if c == nil {
		return ""
	}
	return c.fingerprint
}

// Encrypt encrypts plaintext with a random nonce and encodes nonce+ciphertext in base64.
func (c *Cipher) Encrypt(plaintext string) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt decodes and decrypts a base64 AES-256-GCM payload produced by Encrypt.
func (c *Cipher) Decrypt(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	nonceSize := c.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("ciphertext too short")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := c.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext: %w", err)
	}
	return string(plain), nil
}

// GenerateAccessKeyID returns a 20-character uppercase S3-style access key ID prefixed with KLD.
func GenerateAccessKeyID() (string, error) {
	suffix, err := randomString(accessKeyAlphabet, 17)
	if err != nil {
		return "", err
	}
	return "KLD" + suffix, nil
}

// GenerateSecretAccessKey returns a 40-character S3-style secret access key.
func GenerateSecretAccessKey() (string, error) {
	return randomString(secretKeyAlphabet, 40)
}

// GenerateToken returns 32 cryptographically random bytes encoded as hex.
func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// HashToken returns the lowercase SHA-256 hex digest of a session token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateVersionID returns a 24-character base62 version identifier.
func GenerateVersionID() (string, error) {
	return randomString(base62Alphabet, 24)
}

// GenerateUploadID returns a 32-character base62 multipart upload identifier.
func GenerateUploadID() (string, error) {
	return randomString(base62Alphabet, 32)
}

// GenerateRequestID returns a 16-character uppercase hex request identifier.
func GenerateRequestID() string {
	buf := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "0000000000000000"
	}
	return fmt.Sprintf("%X", buf)
}

func randomString(alphabet string, length int) (string, error) {
	out := make([]byte, length)
	max := big.NewInt(int64(len(alphabet)))
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("generate random char: %w", err)
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
