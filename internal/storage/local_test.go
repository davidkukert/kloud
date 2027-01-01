package storage

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/davidkukert/kloud/internal/model"
)

func TestLocalStoreCRUDAndCopy(t *testing.T) {
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	payload := []byte("hello kloud object storage!")
	res, err := store.Put(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if res.Size != int64(len(payload)) {
		t.Fatalf("size mismatch: got %d want %d", res.Size, len(payload))
	}
	sum := md5.Sum(payload)
	if res.ETag != hex.EncodeToString(sum[:]) {
		t.Fatalf("etag mismatch: got %s want %s", res.ETag, hex.EncodeToString(sum[:]))
	}

	f, err := store.Open(res.StorageKey)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read mismatch: got %q err=%v", got, err)
	}

	copied, err := store.Copy(res.StorageKey)
	if err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if copied.StorageKey == res.StorageKey || copied.ETag != res.ETag {
		t.Fatalf("unexpected copy result: %+v", copied)
	}

	if err := store.Delete(res.StorageKey); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Open(res.StorageKey); !os.IsNotExist(err) {
		t.Fatalf("expected not exist after delete, got %v", err)
	}
	if err := store.Delete(res.StorageKey); err != nil {
		t.Fatalf("Delete missing should succeed, got %v", err)
	}

	if _, err := store.Open("../etc/passwd"); err != ErrInvalidStorageKey {
		t.Fatalf("expected ErrInvalidStorageKey, got %v", err)
	}
}

func TestLocalStoreMultipartAssemble(t *testing.T) {
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	uploadID := "uploadABC123"
	chunks := [][]byte{
		bytes.Repeat([]byte("A"), 1024),
		bytes.Repeat([]byte("B"), 2048),
		bytes.Repeat([]byte("C"), 512),
	}

	var sources []PartSource
	var concatMD5 []byte
	var expectedBody []byte
	for i, ch := range chunks {
		part, err := store.PutPart(uploadID, i+1, bytes.NewReader(ch), 0)
		if err != nil {
			t.Fatalf("PutPart %d: %v", i+1, err)
		}
		sources = append(sources, PartSource{
			PartNumber: i + 1,
			StorageKey: part.StorageKey,
			ETag:       part.ETag,
			Size:       part.Size,
		})
		s := md5.Sum(ch)
		concatMD5 = append(concatMD5, s[:]...)
		expectedBody = append(expectedBody, ch...)
	}

	assembled, err := store.AssembleParts(uploadID, sources)
	if err != nil {
		t.Fatalf("AssembleParts: %v", err)
	}

	wantComposite := md5.Sum(concatMD5)
	wantETag := hex.EncodeToString(wantComposite[:]) + "-3"
	if assembled.ETag != wantETag {
		t.Fatalf("composite etag mismatch: got %q want %q", assembled.ETag, wantETag)
	}

	f, err := store.Open(assembled.StorageKey)
	if err != nil {
		t.Fatalf("Open assembled: %v", err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || !bytes.Equal(got, expectedBody) {
		t.Fatalf("assembled body mismatch: len=%d want=%d err=%v", len(got), len(expectedBody), err)
	}

	if err := store.CleanupMultipart(uploadID); err != nil {
		t.Fatalf("CleanupMultipart: %v", err)
	}
}

func TestLocalStorePutPartUniqueStorageKeys(t *testing.T) {
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	p1, err := store.PutPart("up-unique", 1, bytes.NewReader([]byte("first")), 0)
	if err != nil {
		t.Fatalf("PutPart 1: %v", err)
	}
	p2, err := store.PutPart("up-unique", 1, bytes.NewReader([]byte("second")), 0)
	if err != nil {
		t.Fatalf("PutPart 1 retry: %v", err)
	}
	if p1.StorageKey == p2.StorageKey {
		t.Fatalf("expected unique storage keys on part overwrite, both were %q", p1.StorageKey)
	}
	f, err := store.Open(p1.StorageKey)
	if err != nil {
		t.Fatalf("expected prior part blob to stay intact: %v", err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if string(got) != "first" {
		t.Fatalf("prior part content mutated: got %q", got)
	}
}

type failingReader struct {
	sent bool
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, []byte("partial zstd data"))
		return n, nil
	}
	return 0, r.err
}

func TestLocalStoreZstdErrorNoDeadlockAndMaxSize(t *testing.T) {
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	// Reader failure during zstd compression must return promptly without deadlocking.
	done := make(chan error, 1)
	wantErr := errors.New("boom read error")
	go func() {
		_, putErr := store.PutAdvanced(&failingReader{err: wantErr}, 0, nil, model.CompressionZstd)
		done <- putErr
	}()
	select {
	case gotErr := <-done:
		if gotErr == nil {
			t.Fatal("expected error from failing reader during zstd PutAdvanced")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PutAdvanced with zstd deadlocked on reader error")
	}

	// Exceeding maxBytes must wrap ErrMaxUploadSizeExceeded (with and without zstd).
	for _, comp := range []string{"", model.CompressionZstd} {
		doneMax := make(chan error, 1)
		go func(c string) {
			_, putErr := store.PutAdvanced(bytes.NewReader(bytes.Repeat([]byte("A"), 200)), 64, nil, c)
			doneMax <- putErr
		}(comp)
		select {
		case gotErr := <-doneMax:
			if !errors.Is(gotErr, ErrMaxUploadSizeExceeded) {
				t.Fatalf("comp=%q: expected ErrMaxUploadSizeExceeded, got %v", comp, gotErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("comp=%q: PutAdvanced deadlocked when exceeding maxBytes", comp)
		}
	}

	// Destination directory unwritable/missing must fail cleanly without deadlocking compressor goroutine.
	destMissing := filepath.Join(t.TempDir(), "nonexistent", "dir", "blob")
	tmpFile := filepath.Join(t.TempDir(), "tmp-blob")
	doneW := make(chan error, 1)
	go func() {
		_, wErr := writeAdvancedAtomically(tmpFile, destMissing, bytes.NewReader(bytes.Repeat([]byte("Z"), 256*1024)), 0, nil, model.CompressionZstd)
		doneW <- wErr
	}()
	select {
	case gotErr := <-doneW:
		if gotErr == nil {
			t.Fatal("expected error renaming into nonexistent directory")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("writeAdvancedAtomically with zstd deadlocked on rename error")
	}
}
