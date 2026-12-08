package syslog

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "syslog-test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

type tlsTestServer struct {
	*Server
	addr string
	logs LogPartsChannel
	errs chan error
}

func startTLSTestServer(t *testing.T, handshakeTimeout time.Duration) *tlsTestServer {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", testTLSConfig(t))
	if err != nil {
		t.Fatal(err)
	}

	ts := &tlsTestServer{
		Server: NewServer(),
		addr:   ln.Addr().String(),
		logs:   make(LogPartsChannel, 10),
		errs:   make(chan error, 10),
	}
	ts.SetFormat(RFC5424)
	ts.SetHandler(NewChannelHandler(ts.logs))
	ts.SetErrChannel(ts.errs)
	ts.SetTlsHandshakeTimeout(handshakeTimeout)
	ts.SetTlsPeerNameFunc(func(*tls.Conn) (string, bool) { return "", true })
	if err = ts.ListenOn(ln); err != nil {
		t.Fatal(err)
	}
	if err = ts.Boot(); err != nil {
		t.Fatal(err)
	}

	return ts
}

// stall opens a TCP connection to the TLS listener and never starts the handshake.
func (ts *tlsTestServer) stall(t *testing.T) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	return conn
}

func TestTLSStalledHandshakeDoesNotBlockAccept(t *testing.T) {
	ts := startTLSTestServer(t, time.Minute)
	t.Cleanup(func() { _ = ts.Kill() })

	ts.stall(t)

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ts.addr,
		&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("second client blocked by stalled handshake: %v", err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("<34>1 - host app - - - hello\n")); err != nil {
		t.Fatal(err)
	}

	select {
	case parts := <-ts.logs:
		if parts["message"] != "hello" {
			t.Fatalf("unexpected log: %v", parts)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("message of second client not received")
	}
}

func TestTLSHandshakeTimeout(t *testing.T) {
	ts := startTLSTestServer(t, 200*time.Millisecond)
	t.Cleanup(func() { _ = ts.Kill() })

	conn := ts.stall(t)

	select {
	case err := <-ts.errs:
		var he *HandshakeError
		if !errors.As(err, &he) {
			t.Fatalf("unexpected error %T: %v", err, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled handshake did not time out")
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("stalled connection still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("stalled connection was not closed by the server")
	}
}

func TestKillAbortsPendingHandshake(t *testing.T) {
	ts := startTLSTestServer(t, time.Minute)
	go func() {
		for range ts.errs {
		}
	}()

	ts.stall(t)
	// Let the server accept the connection and start the handshake.
	time.Sleep(100 * time.Millisecond)

	if err := ts.Kill(); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		ts.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Wait blocked by pending handshake after Kill")
	}
}
