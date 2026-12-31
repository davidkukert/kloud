package crypto

import (
	"strings"
	"testing"
)

func TestCipherRoundTrip(t *testing.T) {
	c, err := NewCipher("test-secret-material")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	plain := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	enc1, err := c.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt #1: %v", err)
	}
	enc2, err := c.Encrypt(plain)
	if err != nil {
		t.Fatalf("Encrypt #2: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("expected different nonces to produce distinct ciphertexts")
	}

	dec, err := c.Decrypt(enc1)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec != plain {
		t.Fatalf("Decrypt mismatch: got %q want %q", dec, plain)
	}

	other, err := NewCipher("different-key")
	if err != nil {
		t.Fatalf("NewCipher other: %v", err)
	}
	if _, err := other.Decrypt(enc1); err == nil {
		t.Fatalf("expected decrypt with wrong key to fail")
	}
}

func TestGenerators(t *testing.T) {
	ak, err := GenerateAccessKeyID()
	if err != nil {
		t.Fatalf("GenerateAccessKeyID: %v", err)
	}
	if len(ak) != 20 || !strings.HasPrefix(ak, "KLD") {
		t.Fatalf("unexpected access key ID: %q", ak)
	}

	sk, err := GenerateSecretAccessKey()
	if err != nil {
		t.Fatalf("GenerateSecretAccessKey: %v", err)
	}
	if len(sk) != 40 {
		t.Fatalf("unexpected secret key length: %d", len(sk))
	}

	tok, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if len(tok) != 64 {
		t.Fatalf("unexpected token length: %d", len(tok))
	}
	if HashToken(tok) == tok || len(HashToken(tok)) != 64 {
		t.Fatalf("unexpected token hash: %q", HashToken(tok))
	}

	vid, err := GenerateVersionID()
	if err != nil || len(vid) != 24 {
		t.Fatalf("unexpected version id: %q err=%v", vid, err)
	}

	uid, err := GenerateUploadID()
	if err != nil || len(uid) != 32 {
		t.Fatalf("unexpected upload id: %q err=%v", uid, err)
	}
}
