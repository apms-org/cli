package apm

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/draw"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
)

const (
	thumbMaxSide  = 320
	thumbMaxBytes = 96 << 10
)

// MakeThumbnail makes a JPEG of at most 320 px on its longest side and
// 96 KiB from a JPEG, PNG or GIF image.
func MakeThumbnail(data []byte) ([]byte, error) {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for _, side := range []int{thumbMaxSide, 240, 160} {
		small := shrinkImage(img, side)
		for _, q := range []int{75, 60, 45} {
			var buf bytes.Buffer
			if err := jpeg.Encode(&buf, small, &jpeg.Options{Quality: q}); err != nil {
				return nil, err
			}
			if buf.Len() <= thumbMaxBytes {
				return buf.Bytes(), nil
			}
		}
	}
	return nil, errors.New("the thumbnail is too large")
}

// shrinkImage scales img down so its longest side is at most side, averaging
// the source pixels under each target pixel (a box filter). Common formats
// (*image.YCbCr, *image.RGBA, *image.NRGBA) are sampled directly without a
// full-image RGBA copy.
func shrinkImage(img image.Image, side int) *image.RGBA {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	tw, th := w, h
	if w >= h && w > side {
		tw, th = side, max(1, h*side/w)
	} else if h > w && h > side {
		tw, th = max(1, w*side/h), side
	}
	if tw == w && th == h {
		if rgba, ok := img.(*image.RGBA); ok && b.Min == (image.Point{}) {
			return rgba
		}
		dst := image.NewRGBA(image.Rect(0, 0, w, h))
		draw.Draw(dst, dst.Bounds(), img, b.Min, draw.Src)
		return dst
	}
	dst := image.NewRGBA(image.Rect(0, 0, tw, th))
	switch src := img.(type) {
	case *image.YCbCr:
		shrinkYCbCr(dst, src, b.Min.X, b.Min.Y, w, h, tw, th)
	case *image.RGBA:
		shrinkPix4(dst, src.Pix, src.Stride, b.Min.X-src.Rect.Min.X, b.Min.Y-src.Rect.Min.Y, w, h, tw, th)
	case *image.NRGBA:
		shrinkPix4(dst, src.Pix, src.Stride, b.Min.X-src.Rect.Min.X, b.Min.Y-src.Rect.Min.Y, w, h, tw, th)
	default:
		rgba := image.NewRGBA(image.Rect(0, 0, w, h))
		draw.Draw(rgba, rgba.Bounds(), img, b.Min, draw.Src)
		shrinkPix4(dst, rgba.Pix, rgba.Stride, 0, 0, w, h, tw, th)
	}
	return dst
}

func shrinkPix4(dst *image.RGBA, pix []byte, stride, ox, oy, w, h, tw, th int) {
	for y := 0; y < th; y++ {
		y0, y1 := y*h/th, max((y+1)*h/th, y*h/th+1)
		drow := dst.Pix[y*dst.Stride:]
		for x := 0; x < tw; x++ {
			x0, x1 := x*w/tw, max((x+1)*w/tw, x*w/tw+1)
			var r, g, bl, a, n int
			for sy := y0; sy < y1; sy++ {
				row := pix[(oy+sy)*stride:]
				for sx := x0; sx < x1; sx++ {
					i := (ox + sx) * 4
					r += int(row[i])
					g += int(row[i+1])
					bl += int(row[i+2])
					a += int(row[i+3])
					n++
				}
			}
			o := drow[x*4 : x*4+4]
			o[0], o[1], o[2], o[3] = uint8(r/n), uint8(g/n), uint8(bl/n), uint8(a/n)
		}
	}
}

func shrinkYCbCr(dst *image.RGBA, src *image.YCbCr, ox, oy, w, h, tw, th int) {
	// Average Y, Cb, Cr directly in each box, then convert once per output pixel.
	var xShift, yShift uint
	switch src.SubsampleRatio {
	case image.YCbCrSubsampleRatio444:
	case image.YCbCrSubsampleRatio422:
		xShift = 1
	case image.YCbCrSubsampleRatio420:
		xShift, yShift = 1, 1
	case image.YCbCrSubsampleRatio440:
		yShift = 1
	default:
		shrinkYCbCrGeneric(dst, src, ox, oy, w, h, tw, th)
		return
	}
	baseX := ox - src.Rect.Min.X
	baseY := oy - src.Rect.Min.Y
	yStride, cStride := src.YStride, src.CStride
	yPix, cbPix, crPix := src.Y, src.Cb, src.Cr

	for y := 0; y < th; y++ {
		y0, y1 := y*h/th, max((y+1)*h/th, y*h/th+1)
		drow := dst.Pix[y*dst.Stride:]
		for x := 0; x < tw; x++ {
			x0, x1 := x*w/tw, max((x+1)*w/tw, x*w/tw+1)
			var sySum, cbSum, crSum, n int
			for sy := y0; sy < y1; sy++ {
				ry := baseY + sy
				yRow := yPix[ry*yStride:]
				cRowOff := (ry >> yShift) * cStride
				cbRow := cbPix[cRowOff:]
				crRow := crPix[cRowOff:]
				for sx := x0; sx < x1; sx++ {
					rx := baseX + sx
					sySum += int(yRow[rx])
					cx := rx >> xShift
					cbSum += int(cbRow[cx])
					crSum += int(crRow[cx])
					n++
				}
			}
			r, g, b := color.YCbCrToRGB(uint8(sySum/n), uint8(cbSum/n), uint8(crSum/n))
			o := drow[x*4 : x*4+4]
			o[0], o[1], o[2], o[3] = r, g, b, 255
		}
	}
}

func shrinkYCbCrGeneric(dst *image.RGBA, src *image.YCbCr, ox, oy, w, h, tw, th int) {
	for y := 0; y < th; y++ {
		y0, y1 := y*h/th, max((y+1)*h/th, y*h/th+1)
		drow := dst.Pix[y*dst.Stride:]
		for x := 0; x < tw; x++ {
			x0, x1 := x*w/tw, max((x+1)*w/tw, x*w/tw+1)
			var sySum, cbSum, crSum, n int
			for sy := y0; sy < y1; sy++ {
				py := oy + sy
				yOff := src.YOffset(ox+x0, py)
				for sx := x0; sx < x1; sx++ {
					px := ox + sx
					ci := src.COffset(px, py)
					sySum += int(src.Y[yOff])
					cbSum += int(src.Cb[ci])
					crSum += int(src.Cr[ci])
					yOff++
					n++
				}
			}
			r, g, b := color.YCbCrToRGB(uint8(sySum/n), uint8(cbSum/n), uint8(crSum/n))
			o := drow[x*4 : x*4+4]
			o[0], o[1], o[2], o[3] = r, g, b, 255
		}
	}
}
