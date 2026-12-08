package syslog

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"gopkg.in/mcuadros/go-syslog.v2/format"
)

var malformedPayloads = []string{
	"<13>",
	"<1>2aaaaaaaaaaaaaaaaaaaa",
	"-5 abc",
	"9223372036854775807 x",
	"4 <13>",
	"<0>Oct 01 00:00:000",
}

type testServer struct {
	*Server
	logs    LogPartsChannel
	errs    chan error
	udpAddr string
	tcpAddr string
}

func startTestServer(t *testing.T, f format.Format, drainErrs bool) *testServer {
	t.Helper()

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ts := &testServer{
		Server:  NewServer(),
		logs:    make(LogPartsChannel, 100),
		errs:    make(chan error, 100),
		udpAddr: udp.LocalAddr().String(),
		tcpAddr: tcp.Addr().String(),
	}
	ts.SetFormat(f)
	ts.SetHandler(NewChannelHandler(ts.logs))
	ts.SetErrChannel(ts.errs)
	if err := ts.ListenOn(udp); err != nil {
		t.Fatal(err)
	}
	if err := ts.ListenOn(tcp); err != nil {
		t.Fatal(err)
	}
	if err := ts.Boot(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ts.Kill() })

	if drainErrs {
		// The server blocks on a full error channel.
		go func() {
			for range ts.errs {
			}
		}()
	}

	return ts
}

func (ts *testServer) send(t *testing.T, network, msg string) {
	t.Helper()
	addr := ts.udpAddr
	if network == "tcp" {
		addr = ts.tcpAddr
		msg += "\n"
	}
	conn, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
}

// waitFor returns once a log containing marker arrives, skipping other logs.
func (ts *testServer) waitFor(t *testing.T, marker string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case parts := <-ts.logs:
			if strings.Contains(fmt.Sprint(parts["content"], parts["message"]), marker) {
				return
			}
		case <-timeout:
			t.Fatalf("no log containing %q received", marker)
		}
	}
}

func TestServerSurvivesMalformedMessages(t *testing.T) {
	valid := map[string]struct {
		f   format.Format
		msg string
	}{
		"RFC3164":   {RFC3164, "<34>Oct 11 22:14:15 host tag: %s"},
		"RFC5424":   {RFC5424, "<34>1 - host app - - - %s"},
		"RFC6587":   {RFC6587, "<34>1 - host app - - - %s"},
		"Automatic": {Automatic, "<34>1 - host app - - - %s"},
	}

	for name, v := range valid {
		for _, network := range []string{"udp", "tcp"} {
			t.Run(name+"/"+network, func(t *testing.T) {
				ts := startTestServer(t, v.f, true)
				for i, payload := range malformedPayloads {
					ts.send(t, network, payload)

					marker := fmt.Sprintf("alive-%d", i)
					msg := fmt.Sprintf(v.msg, marker)
					if v.f == RFC6587 {
						msg = fmt.Sprintf("%d %s", len(msg), msg)
					}
					ts.send(t, network, msg)
					ts.waitFor(t, marker)
				}
			})
		}
	}
}

type panicFormat struct{ splitPanics bool }

type panicParser struct{}

func (panicParser) Parse() error                         { panic("parse") }
func (panicParser) Dump() format.LogParts                { return format.LogParts{} }
func (panicParser) Location(*time.Location)              {}
func (f *panicFormat) GetParser([]byte) format.LogParser { return panicParser{} }
func (f *panicFormat) GetSplitFunc() bufio.SplitFunc {
	if !f.splitPanics {
		return nil
	}
	return func([]byte, bool) (int, []byte, error) { panic("split") }
}

func TestServerRecoversFromParserPanics(t *testing.T) {
	for _, splitPanics := range []bool{false, true} {
		for _, network := range []string{"udp", "tcp"} {
			t.Run(fmt.Sprintf("split=%v/%s", splitPanics, network), func(t *testing.T) {
				ts := startTestServer(t, &panicFormat{splitPanics: splitPanics}, false)
				ts.send(t, network, "anything")

				select {
				case err := <-ts.errs:
					var pe *ParserError
					var se *ScannerError
					if !errors.As(err, &pe) && !errors.As(err, &se) {
						t.Fatalf("unexpected error type %T: %v", err, err)
					}
					if !strings.Contains(err.Error(), "panic") {
						t.Fatalf("unexpected error: %v", err)
					}
				case parts := <-ts.logs:
					t.Fatalf("unexpected log: %v", parts)
				case <-time.After(5 * time.Second):
					t.Fatal("no error reported")
				}
			})
		}
	}
}
