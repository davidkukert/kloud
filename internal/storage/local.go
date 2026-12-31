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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
)

var ErrInvalidStorageKey = errors.New("invalid storage key")

// WriteResult describes an immutable blob written to disk.
type WriteResult struct {
	StorageKey string
	Size       int64  // plaintext size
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
// User-supplied bucket names and object keys never touch filesystem paths.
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

// Put streams r into a temporary file, computes MD5/SHA-256/size, and atomically moves it into objects/.
func (s *LocalStore) Put(r io.Reader) (*WriteResult, error) {
	return s.PutWithLimit(r, 0)
}

// PutWithLimit behaves like Put and fails if more than maxBytes are read (when maxBytes > 0).
func (s *LocalStore) PutWithLimit(r io.Reader, maxBytes int64) (*WriteResult, error) {
	return s.PutEncrypted(r, maxBytes, nil)
}

// PutEncrypted writes r atomically into objects/. When dataKey is non-empty, ciphertext is encrypted
// in 64 KiB AES-256-GCM chunks while Size, ETag (MD5), and SHA256Hex are computed over plaintext.
func (s *LocalStore) PutEncrypted(r io.Reader, maxBytes int64, dataKey []byte) (*WriteResult, error) {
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

	var res *WriteResult
	if len(dataKey) > 0 {
		res, err = writeEncryptedAtomically(tmpPath, destPath, r, maxBytes, dataKey)
	} else {
		res, err = writeAtomically(tmpPath, destPath, r, maxBytes)
	}
	if err != nil {
		return nil, err
	}
	res.StorageKey = storageKey
	return res, nil
}

// Open opens an existing raw stored object blob for reading.
func (s *LocalStore) Open(storageKey string) (*os.File, error) {
	fullPath, err := s.resolveSafePath(storageKey)
	if err != nil {
		return nil, err
	}
	return os.Open(fullPath)
}

// OpenObject opens an object for reading/seeking, transparently decrypting if dataKey is provided.
func (s *LocalStore) OpenObject(storageKey string, dataKey []byte, plaintextSize int64) (io.ReadSeekCloser, error) {
	f, err := s.Open(storageKey)
	if err != nil {
		return nil, err
	}
	if len(dataKey) == 0 {
		return f, nil
	}
	dec, err := NewChunkedDecryptReader(f, dataKey, plaintextSize)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return dec, nil
}

// Copy duplicates an existing blob into a new immutable storage key.
func (s *LocalStore) Copy(srcStorageKey string) (*WriteResult, error) {
	src, err := s.Open(srcStorageKey)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	return s.Put(src)
}

// CopyReencrypted reads an object using srcKey (or plaintext if empty) and writes a new blob encrypted with dstKey (or plaintext if empty).
func (s *LocalStore) CopyReencrypted(srcStorageKey string, srcKey []byte, plaintextSize int64, dstKey []byte) (*WriteResult, error) {
	rc, err := s.OpenObject(srcStorageKey, srcKey, plaintextSize)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return s.PutEncrypted(rc, 0, dstKey)
}

// Delete removes a stored blob from disk, ignoring os.ErrNotExist.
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

// PutPart stores a multipart upload part atomically under multipart/<uploadID>/<partNumber>.
func (s *LocalStore) PutPart(uploadID string, partNumber int, r io.Reader, maxBytes int64) (*WriteResult, error) {
	if !isSafeID(uploadID) {
		return nil, fmt.Errorf("invalid upload id: %q", uploadID)
	}
	if partNumber < 1 || partNumber > 10000 {
		return nil, fmt.Errorf("invalid part number: %d", partNumber)
	}

	storageKey := filepath.ToSlash(filepath.Join("multipart", uploadID, strconv.Itoa(partNumber)))
	destPath, err := s.resolveSafePath(storageKey)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return nil, fmt.Errorf("create multipart dir: %w", err)
	}

	tmpPath := filepath.Join(s.tmpDir, fmt.Sprintf("part-%s-%d-%s", uploadID, partNumber, uuid.NewString()))
	res, err := writeAtomically(tmpPath, destPath, r, maxBytes)
	if err != nil {
		return nil, err
	}
	res.StorageKey = storageKey
	return res, nil
}

// AssembleParts concatenates multipart parts in order into an unencrypted immutable object blob.
func (s *LocalStore) AssembleParts(uploadID string, parts []PartSource) (*WriteResult, error) {
	return s.AssemblePartsEncrypted(uploadID, parts, nil)
}

// AssemblePartsEncrypted concatenates multipart parts in order and optionally encrypts the final blob.
func (s *LocalStore) AssemblePartsEncrypted(uploadID string, parts []PartSource, dataKey []byte) (*WriteResult, error) {
	if len(parts) == 0 {
		return nil, errors.New("cannot assemble zero parts")
	}

	id := uuid.NewString()
	compact := strings.ReplaceAll(id, "-", "")
	storageKey := filepath.ToSlash(filepath.Join("objects", compact[0:2], compact[2:4], id))
	destPath, err := s.resolveSafePath(storageKey)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return nil, fmt.Errorf("create shard dir: %w", err)
	}

	tmpPath := filepath.Join(s.tmpDir, "assemble-"+uploadID+"-"+id)
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("create temp assemble file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = out.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	etagHash := md5.New()
	for _, part := range parts {
		partETag := strings.Trim(part.ETag, `"`)
		rawMD5, err := hex.DecodeString(partETag)
		if err != nil || len(rawMD5) != md5.Size {
			return nil, fmt.Errorf("invalid part %d etag %q", part.PartNumber, part.ETag)
		}
		_, _ = etagHash.Write(rawMD5)
	}

	shaHash := sha256.New()
	pr, pw := io.Pipe()
	copyErrCh := make(chan error, 1)
	go func() {
		var wErr error
		mw := io.MultiWriter(pw, shaHash)
		for _, part := range parts {
			f, openErr := s.Open(part.StorageKey)
			if openErr != nil {
				wErr = fmt.Errorf("open part %d: %w", part.PartNumber, openErr)
				break
			}
			_, cErr := io.Copy(mw, f)
			_ = f.Close()
			if cErr != nil {
				wErr = fmt.Errorf("copy part %d: %w", part.PartNumber, cErr)
				break
			}
		}
		_ = pw.CloseWithError(wErr)
		copyErrCh <- wErr
	}()

	var totalSize int64
	if len(dataKey) > 0 {
		totalSize, err = EncryptStream(out, pr, dataKey)
	} else {
		totalSize, err = io.Copy(out, pr)
	}
	_ = pr.Close()
	if copyErr := <-copyErrCh; copyErr != nil {
		return nil, copyErr
	}
	if err != nil {
		return nil, err
	}

	if err := out.Sync(); err != nil {
		return nil, fmt.Errorf("sync assembled file: %w", err)
	}
	if err := out.Close(); err != nil {
		return nil, fmt.Errorf("close assembled file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return nil, fmt.Errorf("rename assembled file: %w", err)
	}
	cleanup = false

	compositeETag := fmt.Sprintf("%s-%d", hex.EncodeToString(etagHash.Sum(nil)), len(parts))
	return &WriteResult{
		StorageKey: storageKey,
		Size:       totalSize,
		ETag:       compositeETag,
		SHA256Hex:  hex.EncodeToString(shaHash.Sum(nil)),
	}, nil
}

// CleanupMultipart removes all temporary part files associated with an uploadID.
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

// WalkObjects iterates over all blob files stored under objects/.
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

// WalkMultiparts iterates over top-level multipart upload directories under multipart/.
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

// CleanOldTempFiles deletes orphaned temporary files older than olderThan inside tmp/.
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

// DiskUsage returns capacity statistics for the filesystem backing KLOUD_DATA_DIR.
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

func writeAtomically(tmpPath, destPath string, r io.Reader, maxBytes int64) (*WriteResult, error) {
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
	mw := io.MultiWriter(out, md5Hash, shaHash)

	src := r
	if maxBytes > 0 {
		src = io.LimitReader(r, maxBytes+1)
	}
	written, err := io.Copy(mw, src)
	if err != nil {
		return nil, fmt.Errorf("write blob: %w", err)
	}
	if maxBytes > 0 && written > maxBytes {
		return nil, fmt.Errorf("object exceeds maximum upload size (%d bytes)", maxBytes)
	}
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
		Size:      written,
		ETag:      hex.EncodeToString(md5Hash.Sum(nil)),
		SHA256Hex: hex.EncodeToString(shaHash.Sum(nil)),
	}, nil
}

func writeEncryptedAtomically(tmpPath, destPath string, r io.Reader, maxBytes int64, dataKey []byte) (*WriteResult, error) {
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
	tee := io.TeeReader(src, io.MultiWriter(md5Hash, shaHash))
	written, err := EncryptStream(out, tee, dataKey)
	if err != nil {
		return nil, fmt.Errorf("write encrypted blob: %w", err)
	}
	if maxBytes > 0 && written > maxBytes {
		return nil, fmt.Errorf("object exceeds maximum upload size (%d bytes)", maxBytes)
	}
	if err := out.Sync(); err != nil {
		return nil, fmt.Errorf("sync encrypted blob: %w", err)
	}
	if err := out.Close(); err != nil {
		return nil, fmt.Errorf("close encrypted blob: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return nil, fmt.Errorf("rename encrypted blob: %w", err)
	}
	cleanup = false

	return &WriteResult{
		Size:      written,
		ETag:      hex.EncodeToString(md5Hash.Sum(nil)),
		SHA256Hex: hex.EncodeToString(shaHash.Sum(nil)),
	}, nil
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
