package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestP521ExchangeRejectsInvalidPointsAndMatchesGoECDH(t *testing.T) {
	client, err := ecdh.P521().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, secret, err := exchange(25, client.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	public, err := ecdh.P521().NewPublicKey(server)
	if err != nil {
		t.Fatal(err)
	}
	want, err := client.ECDH(public)
	if err != nil || len(secret) != 66 || !bytes.Equal(secret, want) {
		t.Fatalf("P521 shared secret mismatch: %v", err)
	}
	for _, invalid := range [][]byte{nil, {0}, bytes.Repeat([]byte{0}, 133), append([]byte{4}, bytes.Repeat([]byte{255}, 132)...)} {
		if _, _, err = exchange(25, invalid); err == nil {
			t.Fatalf("accepted invalid P521 point: %x", invalid)
		}
	}
}
