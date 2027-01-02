package storage

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
)

var (
	ErrInvalidStorageKey     = errors.New("invalid storage key")
	ErrMaxUploadSizeExceeded = errors.New("object exceeds maximum upload size")
)

// WriteResult describes an immutable blob written to disk.
type WriteResult struct {
	StorageKey string
	Size       int64  // plaintext size
	StoredSize int64  // actual bytes stored on disk (after compression/encryption)
	ETag       string // lowercase hex MD5 (or composite "<md5>-<N>" for multipart) computed over plaintext
	SHA256Hex  string // SHA-256 computed over plaintext
}

// PartSource references an uploaded multipart part stored on disk.
type PartSource struct {
	PartNumber int
	StorageKey string
	ETag       string // raw MD5 hex without quotes
	Size       int64
}

// LocalStore stores immutable object blobs and multipart part files on the local filesystem.
type LocalStore struct {
	rootDir      string
	objectsDir   string
	multipartDir string
	tmpDir       string
}

// NewLocalStore initializes the directory hierarchy under rootDir.
func NewLocalStore(rootDir string) (*LocalStore, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data dir: %w", err)
	}
	s := &LocalStore{
		rootDir:      absRoot,
		objectsDir:   filepath.Join(absRoot, "objects"),
		multipartDir: filepath.Join(absRoot, "multipart"),
		tmpDir:       filepath.Join(absRoot, "tmp"),
	}
	for _, dir := range []string{s.objectsDir, s.multipartDir, s.tmpDir} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create storage dir %s: %w", dir, err)
		}
	}
	return s, nil
}

func (s *LocalStore) Put(r io.Reader) (*WriteResult, error) {
	return s.PutAdvanced(r, 0, nil, "")
}

func (s *LocalStore) PutWithLimit(r io.Reader, maxBytes int64) (*WriteResult, error) {
	return s.PutAdvanced(r, maxBytes, nil, "")
}

func (s *LocalStore) PutEncrypted(r io.Reader, maxBytes int64, dataKey []byte) (*WriteResult, error) {
	return s.PutAdvanced(r, maxBytes, dataKey, "")
}

// PutAdvanced streams plaintext through optional zstd compression and optional chunked AES-256-GCM encryption.
// Size, ETag (MD5), and SHA256Hex are always computed over plaintext; StoredSize holds the on-disk byte count.
func (s *LocalStore) PutAdvanced(r io.Reader, maxBytes int64, dataKey []byte, compression string) (*WriteResult, error) {
	id := uuid.NewString()
	compact := strings.ReplaceAll(id, "-", "")
	storageKey := filepath.ToSlash(filepath.Join("objects", compact[0:2], compact[2:4], id))

	tmpPath := filepath.Join(s.tmpDir, id)
	destPath, err := s.resolveSafePath(storageKey)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return nil, fmt.Errorf("create shard dir: %w", err)
	}

	res, err := writeAdvancedAtomically(tmpPath, destPath, r, maxBytes, dataKey, compression)
	if err != nil {
		return nil, err
	}
	res.StorageKey = storageKey
	return res, nil
}

func (s *LocalStore) Open(storageKey string) (*os.File, error) {
	fullPath, err := s.resolveSafePath(storageKey)
	if err != nil {
		return nil, err
	}
	return os.Open(fullPath)
}

// RootDir returns the absolute root directory backing this LocalStore.
func (s *LocalStore) RootDir() string {
	return s.rootDir
}

// WriteRawBlob atomically restores a raw on-disk blob to storageKey (validating path confinement under objects/ or multipart/)
// and returns the number of bytes written and its lowercase hex SHA-256 digest.
func (s *LocalStore) WriteRawBlob(storageKey string, r io.Reader) (int64, string, error) {
	cleaned := filepath.ToSlash(filepath.Clean(strings.TrimPrefix(storageKey, "/")))
	if !strings.HasPrefix(cleaned, "objects/") && !strings.HasPrefix(cleaned, "multipart/") {
		return 0, "", ErrInvalidStorageKey
	}
	destPath, err := s.resolveSafePath(cleaned)
	if err != nil {
		return 0, "", err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return 0, "", fmt.Errorf("create blob parent dir: %w", err)
	}

	tmpPath := filepath.Join(s.tmpDir, "restore-"+uuid.NewString())
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return 0, "", fmt.Errorf("create restore temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		_ = f.Close()
		return 0, "", fmt.Errorf("write restored blob: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, "", fmt.Errorf("sync restored blob: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, "", fmt.Errorf("close restored blob: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return 0, "", fmt.Errorf("commit restored blob: %w", err)
	}
	cleanup = false
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func (s *LocalStore) OpenObject(storageKey string, dataKey []byte, plaintextSize int64) (io.ReadSeekCloser, error) {
	return s.OpenObjectAdvanced(storageKey, dataKey, plaintextSize, "")
}

// OpenObjectAdvanced opens a stored blob and transparently reverses encryption and zstd compression.
func (s *LocalStore) OpenObjectAdvanced(storageKey string, dataKey []byte, plaintextSize int64, compression string) (io.ReadSeekCloser, error) {
	f, err := s.Open(storageKey)
	if err != nil {
		return nil, err
	}
	var reader io.ReadSeekCloser = f
	if len(dataKey) > 0 {
		encPlainSize := plaintextSize
		if compression == model.CompressionZstd {
			// When zstd-compressed before encrypting, derive compressed size from disk file stat.
			encPlainSize = -1
		}
		dec, err := NewChunkedDecryptReader(f, dataKey, encPlainSize)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		reader = dec
	}
	if compression == model.CompressionZstd {
		zr, err := newZstdReadSeekCloser(reader, plaintextSize)
		if err != nil {
			_ = reader.Close()
			return nil, err
		}
		return zr, nil
	}
	return reader, nil
}

func (s *LocalStore) Copy(srcStorageKey string) (*WriteResult, error) {
	src, err := s.Open(srcStorageKey)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	return s.Put(src)
}

func (s *LocalStore) CopyReencrypted(srcStorageKey string, srcKey []byte, plaintextSize int64, dstKey []byte) (*WriteResult, error) {
	return s.CopyAdvanced(srcStorageKey, srcKey, plaintextSize, "", dstKey, "")
}

func (s *LocalStore) CopyAdvanced(srcStorageKey string, srcKey []byte, plaintextSize int64, srcComp string, dstKey []byte, dstComp string) (*WriteResult, error) {
	rc, err := s.OpenObjectAdvanced(srcStorageKey, srcKey, plaintextSize, srcComp)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return s.PutAdvanced(rc, 0, dstKey, dstComp)
}

func (s *LocalStore) Delete(storageKey string) error {
	if storageKey == "" {
		return nil
	}
	fullPath, err := s.resolveSafePath(storageKey)
	if err != nil {
		return err
	}
	if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *LocalStore) PutPart(uploadID string, partNumber int, r io.Reader, maxBytes int64) (*WriteResult, error) {
	return s.PutPartAdvanced(uploadID, partNumber, r, maxBytes, nil)
}

func (s *LocalStore) PutPartAdvanced(uploadID string, partNumber int, r io.Reader, maxBytes int64, dataKey []byte) (*WriteResult, error) {
	if !isSafeID(uploadID) {
		return nil, fmt.Errorf("invalid upload id: %q", uploadID)
	}
	if partNumber < 1 || partNumber > 10000 {
		return nil, fmt.Errorf("invalid part number: %d", partNumber)
	}

	storageKey := filepath.ToSlash(filepath.Join("multipart", uploadID, fmt.Sprintf("%d-%s", partNumber, uuid.NewString())))
	destPath, err := s.resolveSafePath(storageKey)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return nil, fmt.Errorf("create multipart dir: %w", err)
	}

	tmpPath := filepath.Join(s.tmpDir, fmt.Sprintf("part-%s-%d-%s", uploadID, partNumber, uuid.NewString()))
	res, err := writeAdvancedAtomically(tmpPath, destPath, r, maxBytes, dataKey, "")
	if err != nil {
		return nil, err
	}
	res.StorageKey = storageKey
	return res, nil
}

func (s *LocalStore) AssembleParts(uploadID string, parts []PartSource) (*WriteResult, error) {
	return s.AssemblePartsWithPartKey(uploadID, parts, nil, nil, "")
}

func (s *LocalStore) AssemblePartsEncrypted(uploadID string, parts []PartSource, dataKey []byte) (*WriteResult, error) {
	return s.AssemblePartsWithPartKey(uploadID, parts, nil, dataKey, "")
}

// AssemblePartsAdvanced concatenates multipart parts in order with optional zstd compression and SSE-S3 encryption.
func (s *LocalStore) AssemblePartsAdvanced(uploadID string, parts []PartSource, dataKey []byte, compression string) (*WriteResult, error) {
	return s.AssemblePartsWithPartKey(uploadID, parts, nil, dataKey, compression)
}

// AssemblePartsWithPartKey concatenates multipart parts (decrypting each part with partKey if set) and writes the final blob.
func (s *LocalStore) AssemblePartsWithPartKey(uploadID string, parts []PartSource, partKey, dataKey []byte, compression string) (*WriteResult, error) {
	if len(parts) == 0 {
		return nil, errors.New("cannot assemble zero parts")
	}

	etagHash := md5.New()
	for _, part := range parts {
		partETag := strings.Trim(part.ETag, `"`)
		rawMD5, err := hex.DecodeString(partETag)
		if err != nil || len(rawMD5) != md5.Size {
			return nil, fmt.Errorf("invalid part %d etag %q", part.PartNumber, part.ETag)
		}
		_, _ = etagHash.Write(rawMD5)
	}

	pr, pw := io.Pipe()
	copyErrCh := make(chan error, 1)
	go func() {
		var wErr error
		for _, part := range parts {
			var (
				rc      io.ReadCloser
				openErr error
			)
			if len(partKey) > 0 {
				rc, openErr = s.OpenObject(part.StorageKey, partKey, part.Size)
			} else {
				rc, openErr = s.Open(part.StorageKey)
			}
			if openErr != nil {
				wErr = fmt.Errorf("open part %d: %w", part.PartNumber, openErr)
				break
			}
			_, cErr := io.Copy(pw, rc)
			_ = rc.Close()
			if cErr != nil {
				wErr = fmt.Errorf("copy part %d: %w", part.PartNumber, cErr)
				break
			}
		}
		_ = pw.CloseWithError(wErr)
		copyErrCh <- wErr
	}()

	res, err := s.PutAdvanced(pr, 0, dataKey, compression)
	_ = pr.Close()
	if copyErr := <-copyErrCh; copyErr != nil {
		if res != nil {
			_ = s.Delete(res.StorageKey)
		}
		return nil, copyErr
	}
	if err != nil {
		return nil, err
	}
	res.ETag = fmt.Sprintf("%s-%d", hex.EncodeToString(etagHash.Sum(nil)), len(parts))
	return res, nil
}

func (s *LocalStore) CleanupMultipart(uploadID string) error {
	if !isSafeID(uploadID) {
		return nil
	}
	dir := filepath.Join(s.multipartDir, uploadID)
	absDir, err := filepath.Abs(dir)
	if err != nil || !strings.HasPrefix(absDir, s.multipartDir+string(os.PathSeparator)) {
		return ErrInvalidStorageKey
	}
	return os.RemoveAll(absDir)
}

func (s *LocalStore) WalkObjects(fn func(storageKey string, modTime time.Time, size int64) error) error {
	return filepath.WalkDir(s.objectsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(s.rootDir, path)
		if err != nil {
			return err
		}
		return fn(filepath.ToSlash(rel), info.ModTime(), info.Size())
	})
}

func (s *LocalStore) WalkMultiparts(fn func(uploadID string, modTime time.Time) error) error {
	entries, err := os.ReadDir(s.multipartDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if err := fn(entry.Name(), info.ModTime()); err != nil {
			return err
		}
	}
	return nil
}

func (s *LocalStore) CleanOldTempFiles(olderThan time.Duration) (removed int, reclaimed int64, err error) {
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	cutoff := time.Now().Add(-olderThan)
	for _, entry := range entries {
		info, infoErr := entry.Info()
		if infoErr != nil || info.ModTime().After(cutoff) {
			continue
		}
		fullPath := filepath.Join(s.tmpDir, entry.Name())
		if rmErr := os.RemoveAll(fullPath); rmErr == nil {
			removed++
			reclaimed += info.Size()
		}
	}
	return removed, reclaimed, nil
}

func (s *LocalStore) DiskUsage() (*model.DiskStats, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(s.rootDir, &stat); err != nil {
		return nil, err
	}
	total := stat.Blocks * uint64(stat.Bsize)
	free := stat.Bavail * uint64(stat.Bsize)
	var used uint64
	if total >= free {
		used = total - free
	}
	var pct float64
	if total > 0 {
		pct = float64(used) / float64(total) * 100
	}
	return &model.DiskStats{
		TotalBytes: total,
		FreeBytes:  free,
		UsedBytes:  used,
		UsedPct:    pct,
	}, nil
}

func (s *LocalStore) resolveSafePath(storageKey string) (string, error) {
	if storageKey == "" || strings.HasPrefix(storageKey, "/") || strings.Contains(storageKey, "\\") {
		return "", ErrInvalidStorageKey
	}
	cleaned := filepath.Clean(filepath.FromSlash(storageKey))
	if cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", ErrInvalidStorageKey
	}
	full := filepath.Join(s.rootDir, cleaned)
	rel, err := filepath.Rel(s.rootDir, full)
	if err != nil || strings.HasPrefix(rel, "..") || rel == "." {
		return "", ErrInvalidStorageKey
	}
	if !strings.HasPrefix(rel, "objects"+string(os.PathSeparator)) &&
		!strings.HasPrefix(rel, "multipart"+string(os.PathSeparator)) {
		return "", ErrInvalidStorageKey
	}
	return full, nil
}

func writeAdvancedAtomically(tmpPath, destPath string, r io.Reader, maxBytes int64, dataKey []byte, compression string) (*WriteResult, error) {
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = out.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	md5Hash := md5.New()
	shaHash := sha256.New()
	src := r
	if maxBytes > 0 {
		src = io.LimitReader(r, maxBytes+1)
	}
	var plaintextSize int64
	tee := io.TeeReader(src, &countingMultiWriter{w: io.MultiWriter(md5Hash, shaHash), n: &plaintextSize})

	var pipeSrc io.Reader = tee
	var pipeReader *io.PipeReader
	var compErrCh chan error
	if compression == model.CompressionZstd {
		pr, pw := io.Pipe()
		pipeReader = pr
		compErrCh = make(chan error, 1)
		go func() {
			enc, encErr := zstd.NewWriter(pw)
			if encErr != nil {
				_ = pw.CloseWithError(encErr)
				compErrCh <- encErr
				return
			}
			_, cErr := io.Copy(enc, tee)
			closeErr := enc.Close()
			if cErr == nil {
				cErr = closeErr
			}
			_ = pw.CloseWithError(cErr)
			compErrCh <- cErr
		}()
		pipeSrc = pr
	}

	if len(dataKey) > 0 {
		_, err = EncryptStream(out, pipeSrc, dataKey)
	} else {
		_, err = io.Copy(out, pipeSrc)
	}
	if pipeReader != nil {
		_ = pipeReader.Close()
	}
	var compErr error
	if compErrCh != nil {
		compErr = <-compErrCh
	}
	if err != nil {
		return nil, fmt.Errorf("write blob: %w", err)
	}
	if compErr != nil && !errors.Is(compErr, io.ErrClosedPipe) {
		return nil, fmt.Errorf("compress stream: %w", compErr)
	}
	if maxBytes > 0 && plaintextSize > maxBytes {
		return nil, fmt.Errorf("%w (%d bytes)", ErrMaxUploadSizeExceeded, maxBytes)
	}
	info, err := out.Stat()
	if err != nil {
		return nil, err
	}
	storedSize := info.Size()
	if err := out.Sync(); err != nil {
		return nil, fmt.Errorf("sync blob: %w", err)
	}
	if err := out.Close(); err != nil {
		return nil, fmt.Errorf("close blob: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return nil, fmt.Errorf("rename blob: %w", err)
	}
	cleanup = false

	return &WriteResult{
		Size:       plaintextSize,
		StoredSize: storedSize,
		ETag:       hex.EncodeToString(md5Hash.Sum(nil)),
		SHA256Hex:  hex.EncodeToString(shaHash.Sum(nil)),
	}, nil
}

type countingMultiWriter struct {
	w io.Writer
	n *int64
}

func (c *countingMultiWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	*c.n += int64(n)
	return n, err
}

func isSafeID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
