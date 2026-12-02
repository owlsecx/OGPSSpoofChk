package main

import (
	"encoding/binary"
	"errors"
)

// ============================ BYTE / BIT UTILITIES ============================

// bitReader reads MSB-first bits from a byte slice.
type bitReader struct {
	data []byte
	pos  int // bit position
}

func newBitReader(b []byte) *bitReader { return &bitReader{data: b} }

func (br *bitReader) remaining() int { return len(br.data)*8 - br.pos }

func (br *bitReader) bit() int {
	if br.pos >= len(br.data)*8 {
		return 0
	}
	byteIdx := br.pos / 8
	bitIdx := 7 - uint(br.pos%8)
	br.pos++
	return int((br.data[byteIdx] >> bitIdx) & 1)
}

func (br *bitReader) bits(n int) uint64 {
	var v uint64
	for i := 0; i < n; i++ {
		v = (v << 1) | uint64(br.bit())
	}
	return v
}

func (br *bitReader) align() {
	if br.pos%8 != 0 {
		br.pos += 8 - (br.pos % 8)
	}
}

// leReader / beReader provide bounds-checked integer reads.
type byteCursor struct {
	b   []byte
	off int
	err error
}

func newCursor(b []byte) *byteCursor { return &byteCursor{b: b} }

func (c *byteCursor) rem() int { return len(c.b) - c.off }

func (c *byteCursor) u8() uint8 {
	if c.off+1 > len(c.b) {
		c.err = errors.New("eof u8")
		return 0
	}
	v := c.b[c.off]
	c.off++
	return v
}

func (c *byteCursor) u16le() uint16 {
	if c.off+2 > len(c.b) {
		c.err = errors.New("eof u16")
		return 0
	}
	v := binary.LittleEndian.Uint16(c.b[c.off:])
	c.off += 2
	return v
}

func (c *byteCursor) u16be() uint16 {
	if c.off+2 > len(c.b) {
		c.err = errors.New("eof u16be")
		return 0
	}
	v := binary.BigEndian.Uint16(c.b[c.off:])
	c.off += 2
	return v
}

func (c *byteCursor) u32le() uint32 {
	if c.off+4 > len(c.b) {
		c.err = errors.New("eof u32")
		return 0
	}
	v := binary.LittleEndian.Uint32(c.b[c.off:])
	c.off += 4
	return v
}

func (c *byteCursor) u32be() uint32 {
	if c.off+4 > len(c.b) {
		c.err = errors.New("eof u32be")
		return 0
	}
	v := binary.BigEndian.Uint32(c.b[c.off:])
	c.off += 4
	return v
}

func (c *byteCursor) u64le() uint64 {
	if c.off+8 > len(c.b) {
		c.err = errors.New("eof u64")
		return 0
	}
	v := binary.LittleEndian.Uint64(c.b[c.off:])
	c.off += 8
	return v
}

func (c *byteCursor) take(n int) []byte {
	if c.off+n > len(c.b) || n < 0 {
		c.err = errors.New("eof take")
		return nil
	}
	v := c.b[c.off : c.off+n]
	c.off += n
	return v
}
