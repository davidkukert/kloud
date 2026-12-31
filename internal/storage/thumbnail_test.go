package storage

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func writePNGChunk(buf *bytes.Buffer, chunkType string, data []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(data)))
	buf.WriteString(chunkType)
	buf.Write(data)
	h := crc32.NewIEEE()
	_, _ = h.Write([]byte(chunkType))
	_, _ = h.Write(data)
	_ = binary.Write(buf, binary.BigEndian, h.Sum32())
}

func TestGenerateThumbnailJPEGRejectsDecompressionBomb(t *testing.T) {
	// Valid PNG signature + IHDR declaring 20000x20000 RGBA image (1.6 GB uncompressed).
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], 20000)
	binary.BigEndian.PutUint32(ihdr[4:8], 20000)
	ihdr[8] = 8 // bit depth
	ihdr[9] = 6 // RGBA
	writePNGChunk(&buf, "IHDR", ihdr[:])
	writePNGChunk(&buf, "IEND", nil)

	if _, err := GenerateThumbnailJPEG(bytes.NewReader(buf.Bytes()), 320); err == nil {
		t.Fatal("expected GenerateThumbnailJPEG to reject oversized PNG dimensions")
	}
}
