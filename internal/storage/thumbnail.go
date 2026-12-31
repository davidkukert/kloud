package storage

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
)

const (
	maxThumbnailInputBytes = 32 << 20
	maxThumbnailDimension  = 12000
	maxThumbnailPixels     = 40_000_000
)

// GenerateThumbnailJPEG decodes PNG, JPEG, or GIF image data and encodes a bilinear-resized JPEG thumbnail.
func GenerateThumbnailJPEG(r io.Reader, maxWidth int) ([]byte, error) {
	if maxWidth <= 0 || maxWidth > 1024 {
		maxWidth = 320
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxThumbnailInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read image: %w", err)
	}
	if len(raw) > maxThumbnailInputBytes {
		return nil, fmt.Errorf("image exceeds maximum size for thumbnail generation")
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("decode image config: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, fmt.Errorf("empty image dimensions")
	}
	if cfg.Width > maxThumbnailDimension || cfg.Height > maxThumbnailDimension || int64(cfg.Width)*int64(cfg.Height) > maxThumbnailPixels {
		return nil, fmt.Errorf("image dimensions %dx%d exceed thumbnail limit", cfg.Width, cfg.Height)
	}
	src, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("decode image: %w", err)
	}
	bounds := src.Bounds()
	srcW := bounds.Dx()
	srcH := bounds.Dy()
	if srcW <= 0 || srcH <= 0 {
		return nil, fmt.Errorf("empty image dimensions")
	}

	dstW, dstH := srcW, srcH
	if srcW > maxWidth {
		dstW = maxWidth
		dstH = (srcH * maxWidth) / srcW
		if dstH < 1 {
			dstH = 1
		}
	}

	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	for y := 0; y < dstH; y++ {
		sy := float64(y) * float64(srcH-1) / float64(maxInt(dstH-1, 1))
		y0 := int(sy)
		y1 := minInt(y0+1, srcH-1)
		fy := sy - float64(y0)
		for x := 0; x < dstW; x++ {
			sx := float64(x) * float64(srcW-1) / float64(maxInt(dstW-1, 1))
			x0 := int(sx)
			x1 := minInt(x0+1, srcW-1)
			fx := sx - float64(x0)

			c00 := src.At(bounds.Min.X+x0, bounds.Min.Y+y0)
			c10 := src.At(bounds.Min.X+x1, bounds.Min.Y+y0)
			c01 := src.At(bounds.Min.X+x0, bounds.Min.Y+y1)
			c11 := src.At(bounds.Min.X+x1, bounds.Min.Y+y1)
			dst.SetRGBA(x, y, bilerp(c00, c10, c01, c11, fx, fy))
		}
	}

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: 82}); err != nil {
		return nil, fmt.Errorf("encode thumbnail jpeg: %w", err)
	}
	return buf.Bytes(), nil
}

func bilerp(c00, c10, c01, c11 color.Color, fx, fy float64) color.RGBA {
	r00, g00, b00, _ := c00.RGBA()
	r10, g10, b10, _ := c10.RGBA()
	r01, g01, b01, _ := c01.RGBA()
	r11, g11, b11, _ := c11.RGBA()

	interp := func(v00, v10, v01, v11 uint32) uint8 {
		top := float64(v00)*(1-fx) + float64(v10)*fx
		bot := float64(v01)*(1-fx) + float64(v11)*fx
		val := (top*(1-fy) + bot*fy) / 257.0
		if val < 0 {
			return 0
		}
		if val > 255 {
			return 255
		}
		return uint8(val)
	}
	return color.RGBA{
		R: interp(r00, r10, r01, r11),
		G: interp(g00, g10, g01, g11),
		B: interp(b00, b10, b01, b11),
		A: 255,
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
