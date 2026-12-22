//go:build ignore

// Captures the upstream Gecko implementation using the parent fixture's pinned module.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

type capture struct {
	frames [][]byte
	read   int
}

func (c *capture) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.frames = append(c.frames, bytes.Clone(p))
	return len(p), nil
}
func (c *capture) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.read == len(c.frames) {
		return 0, nil, io.EOF
	}
	n := copy(p, c.frames[c.read])
	c.read++
	return n, c.LocalAddr(), nil
}
func (*capture) Close() error                     { return nil }
func (*capture) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (*capture) SetDeadline(time.Time) error      { return nil }
func (*capture) SetReadDeadline(time.Time) error  { return nil }
func (*capture) SetWriteDeadline(time.Time) error { return nil }

type vector struct {
	Name    string   `json:"name"`
	Payload string   `json:"payload"`
	Min     int      `json:"min_packet_size"`
	Max     int      `json:"max_packet_size"`
	Frames  []string `json:"frames"`
}

func main() {
	const password = "independent-gecko-vector"
	var vectors []vector
	for _, tc := range []struct {
		name     string
		size     int
		long     bool
		min, max int
	}{
		{"short-header", 31, false, 512, 1200},
		{"long-header-padded", 257, true, 512, 1200},
		{"maximum-padding-target", 1200, true, 2048, 2048},
		{"payload-exceeds-padding-target", 4097, true, 512, 512},
		{"empty-intermediate-chunks", 1, true, 64, 64},
	} {
		payload := make([]byte, tc.size)
		for i := range payload {
			payload[i] = byte(i*29 + 7)
		}
		if tc.long {
			payload[0] |= 0x80
		}
		c := &capture{}
		conn := NewGeckoConn(c, []byte(password), tc.min, tc.max)
		if n, err := conn.WriteTo(payload, c.LocalAddr()); err != nil || n != len(payload) {
			panic(fmt.Sprintf("write %s: %d %v", tc.name, n, err))
		}
		decoded := make([]byte, 65536)
		if n, _, err := conn.ReadFrom(decoded); err != nil || !bytes.Equal(payload, decoded[:n]) {
			panic(fmt.Sprintf("read %s: %d %v", tc.name, n, err))
		}
		v := vector{Name: tc.name, Payload: hex.EncodeToString(payload), Min: tc.min, Max: tc.max}
		for _, frame := range c.frames {
			v.Frames = append(v.Frames, hex.EncodeToString(frame))
		}
		vectors = append(vectors, v)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(struct {
		Source   string   `json:"source"`
		Password string   `json:"password"`
		Vectors  []vector `json:"vectors"`
	}{"github.com/sagernet/sing-quic@v0.7.2-0.20261020082049-7e0a5869a5f4/hysteria2.NewGeckoConn", password, vectors}); err != nil {
		panic(err)
	}
}
