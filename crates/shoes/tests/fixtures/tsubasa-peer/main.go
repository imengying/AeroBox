// Loopback peer for tsubasa/interop_tests.rs. Only the upstream Go module implements the wire protocol.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func local(addr string) netip.AddrPort {
	ap, err := netip.ParseAddrPort(addr)
	check(err)
	if !ap.Addr().IsLoopback() {
		log.Fatal("expected loopback endpoint")
	}
	return ap
}

func main() {
	args := os.Args[1:]
	if len(args) == 2 && args[0] == "psk" {
		fmt.Printf("%x\n", crypto.DerivePSK(args[1]))
		return
	}
	if !(len(args) == 5 && args[0] == "server" || len(args) == 8 && args[0] == "client") {
		log.Fatal("run this test peer via tsubasa/interop_tests.rs")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tcp, udp := local(args[3]), local(args[4])
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	defer sock.Close()
	cfg := relay.Config{
		PSK: crypto.DerivePSK(args[1]), Streams: true, MaxWire: 1452,
		Win: sizing.Window{Lo: 312, Hi: 532}, Policy: sizing.Auto,
		FEC: relay.FECConfig{Enabled: args[2] == "1"},
	}
	if args[0] == "server" {
		// Only the two echo sockets allocated by this test may be reached.
		cfg.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "tcp" && addr == tcp.String() || network == "udp" && addr == udp.String() {
				return new(net.Dialer).DialContext(ctx, network, addr)
			}
			return nil, fmt.Errorf("unexpected echo target %s %s", network, addr)
		}
		cfg.LookTarget = udp.String()
		cfg.Knock = true
		server := relay.NewServer(sock, net.UDPAddrFromAddrPort(udp), cfg)
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()
		fmt.Println("READY", sock.LocalAddr())
		if err := server.Run(ctx); ctx.Err() == nil {
			check(err)
		}
		return
	}
	server := net.UDPAddrFromAddrPort(local(args[5]))
	cfg.Paths, err = strconv.Atoi(args[7])
	check(err)
	switch args[6] {
	case "bare":
	case "plain":
		cfg.Obfs, cfg.ObfsPrefix = true, "none"
	case "tls":
		cfg.Obfs, cfg.ObfsPrefix = true, "tls"
	case "quic":
		cfg.Look, cfg.LookName = "quic", "local.test"
	default:
		log.Fatal("unknown test mode")
	}
	client := relay.NewClient(sock, server, cfg, 15*time.Second)
	check(client.Start(ctx))
	stream, err := client.OpenStream(tcp.String())
	check(err)
	defer stream.Close()
	check(stream.SetDeadline(time.Now().Add(10 * time.Second)))
	payload := bytes.Repeat([]byte("tsubasa!"), 8192)
	_, err = io.Copy(stream, bytes.NewReader(payload))
	check(err)
	echo := make([]byte, len(payload))
	_, err = io.ReadFull(stream, echo)
	check(err)
	if !bytes.Equal(payload, echo) {
		log.Fatal("TCP echo mismatch")
	}
	flow, err := client.OpenUDP(udp.String())
	check(err)
	defer flow.Close()
	check(flow.SetReadDeadline(time.Now().Add(5 * time.Second)))
	for i := range 5 {
		packet := bytes.Repeat([]byte{byte(i + 1)}, 200)
		check(flow.SendDatagram(packet))
		reply, err := flow.ReadDatagram()
		check(err)
		if !bytes.Equal(packet, reply) {
			log.Fatal("UDP echo mismatch")
		}
	}
	fmt.Println("OK")
}
