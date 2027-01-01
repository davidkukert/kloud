package s3auth

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const maxChunkLineBytes = 8192

// ErrChunkSignatureMismatch is returned when a signed aws-chunked payload chunk fails SigV4 verification.
var ErrChunkSignatureMismatch = errors.New("chunk signature does not match")

// ChunkVerifyConfig holds SigV4 state required to validate STREAMING-AWS4-HMAC-SHA256-PAYLOAD chunks.
type ChunkVerifyConfig struct {
	VerifySignatures       bool
	VerifyTrailerSignature bool
	SigningKey             []byte
	AmzDate                string
	Scope                  string
	SeedSignature          string
}

// IsAWSChunked reports whether the request body uses AWS SigV4/unsigned streaming chunk encoding.
func IsAWSChunked(r *http.Request) bool {
	sha := r.Header.Get("X-Amz-Content-Sha256")
	if strings.HasPrefix(sha, "STREAMING-") {
		return true
	}
	for _, enc := range r.Header.Values("Content-Encoding") {
		for _, part := range strings.Split(enc, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "aws-chunked") {
				return true
			}
		}
	}
	return false
}

// RequiresChunkSignatureVerification reports whether the request uses signed AWS streaming chunks.
func RequiresChunkSignatureVerification(r *http.Request) bool {
	sha := r.Header.Get("X-Amz-Content-Sha256")
	return sha == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" || sha == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
}

// AWSChunkedReader decodes aws-chunked streams including:
//   - STREAMING-UNSIGNED-PAYLOAD-TRAILER
//   - STREAMING-AWS4-HMAC-SHA256-PAYLOAD
//   - STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER
type AWSChunkedReader struct {
	br        *bufio.Reader
	remaining int64
	done      bool
	trailers  http.Header

	verifyCfg       ChunkVerifyConfig
	prevSignature   string
	currentChunkSig string
	chunkHash       interface {
		io.Writer
		Sum([]byte) []byte
		Reset()
	}
}

// NewAWSChunkedReader wraps r to yield only the decoded object payload bytes without chunk signature validation.
func NewAWSChunkedReader(r io.Reader) *AWSChunkedReader {
	return NewAWSChunkedReaderWithVerify(r, ChunkVerifyConfig{})
}

// NewAWSChunkedReaderWithVerify wraps r and validates per-chunk SigV4 signatures when cfg.VerifySignatures is true.
func NewAWSChunkedReaderWithVerify(r io.Reader, cfg ChunkVerifyConfig) *AWSChunkedReader {
	cr := &AWSChunkedReader{
		br:            bufio.NewReaderSize(r, 64*1024),
		trailers:      make(http.Header),
		verifyCfg:     cfg,
		prevSignature: strings.ToLower(cfg.SeedSignature),
	}
	if cfg.VerifySignatures {
		cr.chunkHash = sha256.New()
	}
	return cr
}

// Trailers returns any trailer headers parsed after the terminating 0-byte chunk.
func (c *AWSChunkedReader) Trailers() http.Header {
	return c.trailers
}

func (c *AWSChunkedReader) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	for c.remaining == 0 {
		line, err := c.readLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if c.verifyCfg.VerifySignatures {
					return 0, ErrChunkSignatureMismatch
				}
				c.done = true
				return 0, io.EOF
			}
			return 0, fmt.Errorf("read aws-chunk header: %w", err)
		}
		if line == "" {
			continue
		}
		sizeHex := line
		chunkSig := ""
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			sizeHex = line[:semi]
			ext := line[semi+1:]
			for _, part := range strings.Split(ext, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				if ok && strings.EqualFold(k, "chunk-signature") {
					chunkSig = strings.ToLower(strings.TrimSpace(v))
				}
			}
		}
		chunkSize, err := strconv.ParseInt(strings.TrimSpace(sizeHex), 16, 64)
		if err != nil || chunkSize < 0 {
			return 0, fmt.Errorf("invalid aws-chunk size %q", line)
		}
		if c.verifyCfg.VerifySignatures {
			if chunkSig == "" {
				return 0, ErrChunkSignatureMismatch
			}
			c.currentChunkSig = chunkSig
			c.chunkHash.Reset()
		}
		if chunkSize == 0 {
			if c.verifyCfg.VerifySignatures {
				if err := c.verifyChunkSignature(EmptyPayloadHash); err != nil {
					return 0, err
				}
			}
			if err := c.consumeTrailers(); err != nil {
				return 0, err
			}
			c.done = true
			return 0, io.EOF
		}
		c.remaining = chunkSize
	}

	toRead := len(p)
	if int64(toRead) > c.remaining {
		toRead = int(c.remaining)
	}
	n, err := c.br.Read(p[:toRead])
	if n > 0 && c.verifyCfg.VerifySignatures {
		_, _ = c.chunkHash.Write(p[:n])
	}
	c.remaining -= int64(n)
	isEOF := errors.Is(err, io.EOF)
	if c.remaining == 0 && (err == nil || isEOF) {
		if c.verifyCfg.VerifySignatures {
			chunkSum := hex.EncodeToString(c.chunkHash.Sum(nil))
			if sigErr := c.verifyChunkSignature(chunkSum); sigErr != nil {
				return 0, sigErr
			}
		}
		if errCRLF := c.consumeCRLF(); errCRLF != nil {
			if c.verifyCfg.VerifySignatures {
				return 0, ErrChunkSignatureMismatch
			}
			return n, errCRLF
		}
	}
	if isEOF && !c.done {
		if c.verifyCfg.VerifySignatures {
			return 0, ErrChunkSignatureMismatch
		}
		if c.remaining > 0 {
			return n, io.ErrUnexpectedEOF
		}
	}
	return n, err
}

func (c *AWSChunkedReader) verifyChunkSignature(chunkSHA256Hex string) error {
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		c.verifyCfg.AmzDate,
		c.verifyCfg.Scope,
		c.prevSignature,
		EmptyPayloadHash,
		chunkSHA256Hex,
	}, "\n")
	mac := hmac.New(sha256.New, c.verifyCfg.SigningKey)
	mac.Write([]byte(sts))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(c.currentChunkSig)) {
		return ErrChunkSignatureMismatch
	}
	c.prevSignature = expected
	return nil
}

func (c *AWSChunkedReader) consumeTrailers() error {
	trailerMap := make(map[string]string)
	var trailerSig string
	for {
		line, err := c.readLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("read aws-chunk trailer: %w", err)
		}
		if line == "" {
			break
		}
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			k := strings.TrimSpace(line[:colon])
			v := strings.TrimSpace(line[colon+1:])
			if strings.EqualFold(k, "x-amz-trailer-signature") {
				trailerSig = strings.ToLower(v)
				continue
			}
			c.trailers.Add(k, v)
			lk := strings.ToLower(k)
			if existing, ok := trailerMap[lk]; ok {
				trailerMap[lk] = existing + "," + v
			} else {
				trailerMap[lk] = v
			}
		}
	}
	if c.verifyCfg.VerifySignatures && c.verifyCfg.VerifyTrailerSignature {
		if trailerSig == "" {
			return ErrChunkSignatureMismatch
		}
		keys := make([]string, 0, len(trailerMap))
		for k := range trailerMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var canonical strings.Builder
		for _, k := range keys {
			canonical.WriteString(k)
			canonical.WriteByte(':')
			canonical.WriteString(trailerMap[k])
			canonical.WriteByte('\n')
		}
		sum := sha256.Sum256([]byte(canonical.String()))
		sts := strings.Join([]string{
			"AWS4-HMAC-SHA256-TRAILER",
			c.verifyCfg.AmzDate,
			c.verifyCfg.Scope,
			c.prevSignature,
			hex.EncodeToString(sum[:]),
		}, "\n")
		mac := hmac.New(sha256.New, c.verifyCfg.SigningKey)
		mac.Write([]byte(sts))
		expected := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(expected), []byte(trailerSig)) {
			return ErrChunkSignatureMismatch
		}
		c.prevSignature = expected
	}
	return nil
}

func (c *AWSChunkedReader) consumeCRLF() error {
	b, err := c.br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if b == '\r' {
		next, err := c.br.ReadByte()
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if err == nil && next != '\n' {
			_ = c.br.UnreadByte()
		}
		return nil
	}
	if b == '\n' {
		return nil
	}
	return fmt.Errorf("expected CRLF after aws-chunk payload, got byte %q", b)
}

func (c *AWSChunkedReader) readLine() (string, error) {
	var buf []byte
	for {
		frag, err := c.br.ReadSlice('\n')
		if len(buf)+len(frag) > maxChunkLineBytes {
			return "", errors.New("aws-chunk line exceeds maximum allowed length")
		}
		buf = append(buf, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			break
		}
		return "", err
	}
	line := strings.TrimSuffix(string(buf), "\n")
	line = strings.TrimSuffix(line, "\r")
	return line, nil
}
