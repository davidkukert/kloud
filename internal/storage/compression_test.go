package storage

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"testing"

	"github.com/davidkukert/kloud/internal/model"
)

func TestZstdAndCombinedSSE(t *testing.T) {
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	if !ShouldCompress("text/plain", "notes.txt") {
		t.Fatal("expected text/plain compressible")
	}
	if ShouldCompress("image/jpeg", "photo.jpg") {
		t.Fatal("expected jpeg skipped")
	}

	payload := bytes.Repeat([]byte("Kloud compressible log line 0123456789!\n"), 3000)
	key, _ := GenerateDataKey()

	res, err := store.PutAdvanced(bytes.NewReader(payload), 0, key, model.CompressionZstd)
	if err != nil {
		t.Fatalf("PutAdvanced zstd+sse: %v", err)
	}
	if res.Size != int64(len(payload)) {
		t.Fatalf("plaintext size mismatch: got %d want %d", res.Size, len(payload))
	}
	if res.StoredSize >= res.Size/2 {
		t.Fatalf("expected strong zstd compression ratio, stored=%d plain=%d", res.StoredSize, res.Size)
	}

	rc, err := store.OpenObjectAdvanced(res.StorageKey, key, res.Size, model.CompressionZstd)
	if err != nil {
		t.Fatalf("OpenObjectAdvanced: %v", err)
	}
	defer rc.Close()

	full, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(full, payload) {
		t.Fatalf("round-trip mismatch: err=%v len=%d", err, len(full))
	}

	// Backward seek + Range read
	if _, err := rc.Seek(1234, io.SeekStart); err != nil {
		t.Fatalf("Seek backward: %v", err)
	}
	slice := make([]byte, 512)
	if _, err := io.ReadFull(rc, slice); err != nil {
		t.Fatalf("ReadFull after seek: %v", err)
	}
	if !bytes.Equal(slice, payload[1234:1234+512]) {
		t.Fatalf("range read mismatch after seek on zstd+sse stream")
	}

	// SeekEnd should return plaintextSize without decompressing, and subsequent Read returns EOF.
	pos, err := rc.Seek(0, io.SeekEnd)
	if err != nil || pos != res.Size {
		t.Fatalf("SeekEnd: got pos=%d err=%v want=%d", pos, err, res.Size)
	}
	n, err := rc.Read(make([]byte, 16))
	if n != 0 || err != io.EOF {
		t.Fatalf("Read at SeekEnd: got n=%d err=%v want 0, io.EOF", n, err)
	}
	if _, err := rc.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("SeekStart after SeekEnd: %v", err)
	}
	again, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(again, payload) {
		t.Fatalf("ReadAll after SeekStart mismatch: err=%v len=%d", err, len(again))
	}

	// Opening with a plaintextSize larger than actual decompressed bytes and seeking past real end must return ErrUnexpectedEOF.
	rcBad, err := store.OpenObjectAdvanced(res.StorageKey, key, res.Size+4096, model.CompressionZstd)
	if err != nil {
		t.Fatalf("OpenObjectAdvanced overstated size: %v", err)
	}
	defer rcBad.Close()
	if _, err := rcBad.Seek(res.Size+1024, io.SeekStart); err != io.ErrUnexpectedEOF {
		t.Fatalf("expected io.ErrUnexpectedEOF on seek beyond actual zstd stream, got: %v", err)
	}
}

func TestGenerateThumbnailJPEG(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 640, 480))
	for y := 0; y < 480; y++ {
		for x := 0; x < 640; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x % 256), G: uint8(y % 256), B: 180, A: 255})
		}
	}
	var srcBuf bytes.Buffer
	if err := png.Encode(&srcBuf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	thumbBytes, err := GenerateThumbnailJPEG(&srcBuf, 160)
	if err != nil {
		t.Fatalf("GenerateThumbnailJPEG: %v", err)
	}
	decoded, err := jpeg.Decode(bytes.NewReader(thumbBytes))
	if err != nil {
		t.Fatalf("jpeg.Decode: %v", err)
	}
	if decoded.Bounds().Dx() != 160 || decoded.Bounds().Dy() != 120 {
		t.Fatalf("unexpected thumbnail dimensions: %v", decoded.Bounds())
	}
}
