package storage

import (
	"errors"
	"io"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// ShouldCompress reports whether a file type benefits from zstd compression.
// Already-compressed media/archive formats are skipped to avoid wasting CPU.
func ShouldCompress(contentType, key string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	switch {
	case strings.HasPrefix(ct, "video/"),
		strings.HasPrefix(ct, "audio/"),
		ct == "image/jpeg", ct == "image/png", ct == "image/webp", ct == "image/gif",
		ct == "application/zip", ct == "application/gzip", ct == "application/x-gzip",
		ct == "application/zstd", ct == "application/x-zstd", ct == "application/x-7z-compressed",
		ct == "application/x-rar-compressed", ct == "application/pdf", ct == "application/x-xz":
		return false
	}
	ext := strings.ToLower(filepath.Ext(key))
	switch ext {
	case ".jpg", ".jpeg", ".png", ".webp", ".gif", ".mp4", ".webm", ".mov", ".mkv",
		".mp3", ".aac", ".ogg", ".flac", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar", ".pdf":
		return false
	}
	return true
}

type zstdReadSeekCloser struct {
	underlying    io.ReadSeekCloser
	dec           *zstd.Decoder
	plaintextSize int64
	pos           int64
}

func newZstdReadSeekCloser(underlying io.ReadSeekCloser, plaintextSize int64) (*zstdReadSeekCloser, error) {
	dec, err := zstd.NewReader(underlying)
	if err != nil {
		return nil, err
	}
	return &zstdReadSeekCloser{
		underlying:    underlying,
		dec:           dec,
		plaintextSize: plaintextSize,
	}, nil
}

func (z *zstdReadSeekCloser) Read(p []byte) (int, error) {
	if z.pos >= z.plaintextSize {
		return 0, io.EOF
	}
	if z.dec == nil {
		return 0, errors.New("zstd decoder unavailable")
	}
	n, err := z.dec.Read(p)
	z.pos += int64(n)
	return n, err
}

func (z *zstdReadSeekCloser) Seek(offset int64, whence int) (int64, error) {
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = z.pos + offset
	case io.SeekEnd:
		target = z.plaintextSize + offset
	default:
		return 0, errors.New("invalid seek whence")
	}
	if target < 0 {
		return 0, errors.New("negative seek position")
	}
	if target == z.pos {
		return z.pos, nil
	}
	if target >= z.plaintextSize {
		z.pos = target
		return z.pos, nil
	}
	if target < z.pos {
		if z.dec != nil {
			z.dec.Close()
			z.dec = nil
		}
		if _, err := z.underlying.Seek(0, io.SeekStart); err != nil {
			return 0, err
		}
		dec, err := zstd.NewReader(z.underlying)
		if err != nil {
			return 0, err
		}
		z.dec = dec
		z.pos = 0
	}
	if target > z.pos {
		if z.dec == nil {
			return 0, errors.New("zstd decoder unavailable")
		}
		copied, err := io.CopyN(io.Discard, z.dec, target-z.pos)
		z.pos += copied
		if err != nil {
			if errors.Is(err, io.EOF) {
				return z.pos, io.ErrUnexpectedEOF
			}
			return z.pos, err
		}
	}
	return z.pos, nil
}

func (z *zstdReadSeekCloser) Close() error {
	if z.dec != nil {
		z.dec.Close()
		z.dec = nil
	}
	return z.underlying.Close()
}
