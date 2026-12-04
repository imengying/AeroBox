package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"time"
)

// An independent implementation verifies both the certificate chain and
// CertificateVerify, rather than only comparing advertised signature IDs.
func serveMLDSA(level int) {
	params := mldsa.MLDSA44()
	switch level {
	case 44:
	case 65:
		params = mldsa.MLDSA65()
	case 87:
		params = mldsa.MLDSA87()
	default:
		panic("invalid ML-DSA level")
	}
	caKey, err := mldsa.GenerateKey(params)
	if err != nil {
		panic(err)
	}
	leafKey, err := mldsa.GenerateKey(params)
	if err != nil {
		panic(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AeroBox disposable ML-DSA CA"},
		NotBefore: time.Unix(1735689600, 0), NotAfter: time.Unix(2208988800, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.PublicKey(), caKey)
	if err != nil {
		panic(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		panic(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafKey.PublicKey(), caKey)
	if err != nil {
		panic(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	if err = json.NewEncoder(os.Stdout).Encode(map[string]any{"port": listener.Addr().(*net.TCPAddr).Port, "ca": hex.EncodeToString(caDER)}); err != nil {
		panic(err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	for {
		socket, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer socket.Close()
			socket.SetDeadline(time.Now().Add(10 * time.Second))
			conn := tls.Server(socket, config)
			defer conn.Close()
			if _, err := io.Copy(conn, conn); err != nil {
				return
			}
			conn.CloseWrite()
		}()
	}
}
