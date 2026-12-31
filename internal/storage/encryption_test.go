package storage

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalStoreEncryptionAndRandomAccess(t *testing.T) {
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	key, err := GenerateDataKey()
	if err != nil {
		t.Fatalf("GenerateDataKey: %v", err)
	}

	// Empty object round-trip
	emptyRes, err := store.PutEncrypted(bytes.NewReader(nil), 0, key)
	if err != nil {
		t.Fatalf("PutEncrypted empty: %v", err)
	}
	rcEmpty, err := store.OpenObject(emptyRes.StorageKey, key, emptyRes.Size)
	if err != nil {
		t.Fatalf("OpenObject empty: %v", err)
	}
	gotEmpty, _ := io.ReadAll(rcEmpty)
	_ = rcEmpty.Close()
	if len(gotEmpty) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(gotEmpty))
	}

	// Multi-chunk object (> 3 chunks of 64 KiB)
	payload := make([]byte, 210*1024+137)
	for i := range payload {
		payload[i] = byte((i*31 + 17) % 251)
	}

	res, err := store.PutEncrypted(bytes.NewReader(payload), 0, key)
	if err != nil {
		t.Fatalf("PutEncrypted: %v", err)
	}
	if res.Size != int64(len(payload)) {
		t.Fatalf("size mismatch: got %d want %d", res.Size, len(payload))
	}
	wantMD5 := md5.Sum(payload)
	if res.ETag != hex.EncodeToString(wantMD5[:]) {
		t.Fatalf("ETag must match plaintext MD5: got %s want %s", res.ETag, hex.EncodeToString(wantMD5[:]))
	}

	// Verify ciphertext on disk differs from plaintext
	rawDisk, err := os.ReadFile(filepath.Join(store.rootDir, filepath.FromSlash(res.StorageKey)))
	if err != nil {
		t.Fatalf("ReadFile raw: %v", err)
	}
	if bytes.Contains(rawDisk, payload[:1024]) {
		t.Fatalf("disk file appears to contain plaintext")
	}

	// Full decrypt
	rc, err := store.OpenObject(res.StorageKey, key, res.Size)
	if err != nil {
		t.Fatalf("OpenObject: %v", err)
	}
	defer rc.Close()

	full, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(full, payload) {
		t.Fatalf("full decrypt mismatch: err=%v len=%d want=%d", err, len(full), len(payload))
	}

	// Cross-chunk Seek/Range read
	start := int64(encChunkSize - 50)
	length := int64(encChunkSize + 123)
	if _, err := rc.Seek(start, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	part := make([]byte, length)
	if _, err := io.ReadFull(rc, part); err != nil {
		t.Fatalf("ReadFull range: %v", err)
	}
	if !bytes.Equal(part, payload[start:start+length]) {
		t.Fatalf("range decrypt mismatch across chunk boundary")
	}

	// Tampering detection (GCM authentication failure)
	diskPath := filepath.Join(store.rootDir, filepath.FromSlash(res.StorageKey))
	rawDisk[len(rawDisk)-1] ^= 0xFF
	if err := os.WriteFile(diskPath, rawDisk, 0o640); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	rcBad, err := store.OpenObject(res.StorageKey, key, res.Size)
	if err != nil {
		t.Fatalf("OpenObject tampered: %v", err)
	}
	defer rcBad.Close()
	if _, err := io.ReadAll(rcBad); err == nil {
		t.Fatalf("expected GCM authentication error on tampered blob")
	}
}

func TestLocalStoreDiskUsageAndMultipartEncrypted(t *testing.T) {
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	stats, err := store.DiskUsage()
	if err != nil || stats.TotalBytes == 0 {
		t.Fatalf("unexpected DiskUsage: %+v err=%v", stats, err)
	}

	key, _ := GenerateDataKey()
	p1, _ := store.PutPart("up1", 1, bytes.NewReader(bytes.Repeat([]byte("X"), 70000)), 0)
	p2, _ := store.PutPart("up1", 2, bytes.NewReader(bytes.Repeat([]byte("Y"), 10000)), 0)
	res, err := store.AssemblePartsEncrypted("up1", []PartSource{
		{PartNumber: 1, StorageKey: p1.StorageKey, ETag: p1.ETag, Size: p1.Size},
		{PartNumber: 2, StorageKey: p2.StorageKey, ETag: p2.ETag, Size: p2.Size},
	}, key)
	if err != nil {
		t.Fatalf("AssemblePartsEncrypted: %v", err)
	}
	rc, err := store.OpenObject(res.StorageKey, key, res.Size)
	if err != nil {
		t.Fatalf("OpenObject assembled: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	want := append(bytes.Repeat([]byte("X"), 70000), bytes.Repeat([]byte("Y"), 10000)...)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("assembled encrypted mismatch: len=%d err=%v", len(got), err)
	}
}
