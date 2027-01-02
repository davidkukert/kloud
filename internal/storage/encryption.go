package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	encMagic       = "KLOUDENC"
	encVersion     = byte(1)
	encHeaderSize  = 24
	encChunkSize   = 64 * 1024 // 64 KiB plaintext per chunk
	encTagSize     = 16        // AES-GCM authentication tag
	encNoncePrefix = 8         // 8-byte random prefix + 4-byte chunk index = 12-byte GCM nonce
	ssecWrapAAD    = "kloud-ssec-v1"
)

var (
	ErrInvalidEncryptedHeader = errors.New("invalid encrypted object header")
	ErrCorruptEncryptedChunk  = errors.New("corrupt encrypted object chunk")
)

// GenerateDataKey generates a random 256-bit AES data key for SSE-S3 / SSE-C envelope encryption.
func GenerateDataKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate data key: %w", err)
	}
	return key, nil
}

// WrapKeyWithCustomerKey encrypts a 32-byte object DEK under a customer-supplied 32-byte AES-256 key.
// The customer key itself is never persisted by the server.
func WrapKeyWithCustomerKey(customerKey, dataKey []byte) (string, error) {
	if len(dataKey) != 32 {
		return "", fmt.Errorf("expected 32-byte data key, got %d", len(dataKey))
	}
	aead, err := newGCM(customerKey)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate wrap nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, dataKey, []byte(ssecWrapAAD))
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// UnwrapKeyWithCustomerKey authenticates and decrypts a customer-wrapped 32-byte object DEK.
func UnwrapKeyWithCustomerKey(customerKey []byte, wrappedB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(wrappedB64)
	if err != nil {
		return nil, ErrCorruptEncryptedChunk
	}
	aead, err := newGCM(customerKey)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(raw) < ns+aead.Overhead() {
		return nil, ErrCorruptEncryptedChunk
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], []byte(ssecWrapAAD))
	if err != nil || len(plain) != 32 {
		return nil, ErrCorruptEncryptedChunk
	}
	return plain, nil
}

// ValidateEncryptedBlobHeader checks the KLOUDENC container header and chunk framing without requiring the encryption key.
func ValidateEncryptedBlobHeader(f *os.File) error {
	var header [encHeaderSize]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEncryptedHeader, err)
	}
	if string(header[0:8]) != encMagic || header[8] != encVersion {
		return ErrInvalidEncryptedHeader
	}
	cSize := int64(binary.BigEndian.Uint32(header[12:16]))
	if cSize <= 0 || cSize > 16*1024*1024 {
		return ErrInvalidEncryptedHeader
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	dataBytes := info.Size() - encHeaderSize
	if dataBytes < 0 {
		return ErrInvalidEncryptedHeader
	}
	if dataBytes > 0 {
		rem := dataBytes % (cSize + encTagSize)
		if rem > 0 && rem < encTagSize {
			return ErrCorruptEncryptedChunk
		}
	}
	return nil
}

func newGCM(dataKey []byte) (cipher.AEAD, error) {
	if len(dataKey) != 32 {
		return nil, fmt.Errorf("expected 32-byte data key, got %d", len(dataKey))
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func makeChunkNonceAndAAD(prefix []byte, chunkIndex uint32) (nonce [12]byte, aad [4]byte) {
	copy(nonce[:encNoncePrefix], prefix[:encNoncePrefix])
	binary.BigEndian.PutUint32(nonce[encNoncePrefix:], chunkIndex)
	binary.BigEndian.PutUint32(aad[:], chunkIndex)
	return nonce, aad
}

// EncryptStream encrypts src into dst using fixed-size AES-256-GCM chunks for O(1) random-access Range reads.
// Returns the total plaintext byte count written.
func EncryptStream(dst io.Writer, src io.Reader, dataKey []byte) (int64, error) {
	aead, err := newGCM(dataKey)
	if err != nil {
		return 0, err
	}

	var header [encHeaderSize]byte
	copy(header[0:8], encMagic)
	header[8] = encVersion
	binary.BigEndian.PutUint32(header[12:16], uint32(encChunkSize))
	if _, err := io.ReadFull(rand.Reader, header[16:24]); err != nil {
		return 0, fmt.Errorf("generate nonce prefix: %w", err)
	}
	if _, err := dst.Write(header[:]); err != nil {
		return 0, fmt.Errorf("write encrypted header: %w", err)
	}

	prefix := header[16:24]
	plainBuf := make([]byte, encChunkSize)
	cipherBuf := make([]byte, 0, encChunkSize+encTagSize)
	var chunkIndex uint32
	var total int64

	for {
		filled := 0
		var readErr error
		for filled < len(plainBuf) {
			n, err := src.Read(plainBuf[filled:])
			filled += n
			if err != nil {
				readErr = err
				break
			}
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return total, readErr
		}
		if filled > 0 {
			nonce, aad := makeChunkNonceAndAAD(prefix, chunkIndex)
			sealed := aead.Seal(cipherBuf[:0], nonce[:], plainBuf[:filled], aad[:])
			if _, wErr := dst.Write(sealed); wErr != nil {
				return total, fmt.Errorf("write encrypted chunk %d: %w", chunkIndex, wErr)
			}
			chunkIndex++
			total += int64(filled)
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
	}
}

// ChunkedDecryptReader provides random-access io.ReadSeekCloser over a chunk-encrypted *os.File.
type ChunkedDecryptReader struct {
	file          *os.File
	aead          cipher.AEAD
	noncePrefix   [encNoncePrefix]byte
	chunkSize     int64
	plaintextSize int64

	pos        int64
	buf        []byte
	bufStart   int64
	bufValid   bool
	cipherTemp []byte
}

// NewChunkedDecryptReader validates the header and returns an io.ReadSeekCloser over plaintext bytes.
func NewChunkedDecryptReader(f *os.File, dataKey []byte, plaintextSize int64) (*ChunkedDecryptReader, error) {
	aead, err := newGCM(dataKey)
	if err != nil {
		return nil, err
	}
	var header [encHeaderSize]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEncryptedHeader, err)
	}
	if string(header[0:8]) != encMagic || header[8] != encVersion {
		return nil, ErrInvalidEncryptedHeader
	}
	cSize := int64(binary.BigEndian.Uint32(header[12:16]))
	if cSize <= 0 || cSize > 16*1024*1024 {
		return nil, ErrInvalidEncryptedHeader
	}
	var prefix [encNoncePrefix]byte
	copy(prefix[:], header[16:24])

	if plaintextSize < 0 {
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		dataBytes := info.Size() - encHeaderSize
		if dataBytes <= 0 {
			plaintextSize = 0
		} else {
			fullEncChunk := cSize + encTagSize
			fullChunks := dataBytes / fullEncChunk
			rem := dataBytes % fullEncChunk
			plaintextSize = fullChunks * cSize
			if rem > 0 {
				if rem < encTagSize {
					return nil, ErrCorruptEncryptedChunk
				}
				plaintextSize += rem - encTagSize
			}
		}
	}

	return &ChunkedDecryptReader{
		file:          f,
		aead:          aead,
		noncePrefix:   prefix,
		chunkSize:     cSize,
		plaintextSize: plaintextSize,
		cipherTemp:    make([]byte, cSize+encTagSize),
	}, nil
}

func (r *ChunkedDecryptReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.pos >= r.plaintextSize {
		return 0, io.EOF
	}
	if !r.bufValid || r.pos < r.bufStart || r.pos >= r.bufStart+int64(len(r.buf)) {
		if err := r.loadChunk(r.pos / r.chunkSize); err != nil {
			return 0, err
		}
	}
	offset := r.pos - r.bufStart
	n := copy(p, r.buf[offset:])
	r.pos += int64(n)
	return n, nil
}

func (r *ChunkedDecryptReader) Seek(offset int64, whence int) (int64, error) {
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = r.pos + offset
	case io.SeekEnd:
		target = r.plaintextSize + offset
	default:
		return 0, errors.New("invalid seek whence")
	}
	if target < 0 {
		return 0, errors.New("negative seek position")
	}
	r.pos = target
	return r.pos, nil
}

func (r *ChunkedDecryptReader) Close() error {
	return r.file.Close()
}

func (r *ChunkedDecryptReader) loadChunk(chunkIdx int64) error {
	encChunkStride := r.chunkSize + encTagSize
	fileOff := int64(encHeaderSize) + chunkIdx*encChunkStride

	remainingPlain := r.plaintextSize - chunkIdx*r.chunkSize
	if remainingPlain <= 0 {
		return io.EOF
	}
	wantPlain := r.chunkSize
	if remainingPlain < wantPlain {
		wantPlain = remainingPlain
	}
	wantEnc := wantPlain + encTagSize

	if _, err := r.file.Seek(fileOff, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.ReadFull(r.file, r.cipherTemp[:wantEnc]); err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptEncryptedChunk, err)
	}
	nonce, aad := makeChunkNonceAndAAD(r.noncePrefix[:], uint32(chunkIdx))
	plain, err := r.aead.Open(r.buf[:0], nonce[:], r.cipherTemp[:wantEnc], aad[:])
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptEncryptedChunk, err)
	}
	r.buf = plain
	r.bufStart = chunkIdx * r.chunkSize
	r.bufValid = true
	return nil
}
