package format

import (
	"bufio"
	"bytes"
	"testing"
)

// Payloads that used to panic the parsers or the RFC6587 framer.
var malformedPayloads = [][]byte{
	[]byte("<13>"),
	[]byte("<1>2aaaaaaaaaaaaaaaaaaaa"),
	[]byte("<1>2006-01-02T15:04:05Z"),
	[]byte("<0>OCt 01 00:00:000"),
	[]byte("-5 abc"),
	[]byte("9223372036854775807 x"),
	[]byte("18446744073709551616 x"),
	[]byte("+5 abcdef"),
	[]byte("4 <13>"),
	[]byte("0 "),
	[]byte("<1>1 "),
	[]byte("<1>1 - - - - - ["),
	[]byte(""),
}

var allFormats = map[string]Format{
	"RFC3164":   &RFC3164{},
	"RFC5424":   &RFC5424{},
	"RFC6587":   &RFC6587{},
	"Automatic": &Automatic{},
}

func parseAndDump(f Format, line []byte) {
	p := f.GetParser(line)
	_ = p.Parse()
	_ = p.Dump()
}

func scanAll(sf bufio.SplitFunc, data []byte) {
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Split(sf)
	for s.Scan() {
	}
}

func TestMalformedPayloadsDoNotPanic(t *testing.T) {
	for name, f := range allFormats {
		t.Run(name, func(t *testing.T) {
			for _, payload := range malformedPayloads {
				parseAndDump(f, payload)
				if sf := f.GetSplitFunc(); sf != nil {
					scanAll(sf, payload)
					scanAll(sf, append(append([]byte{}, payload...), '\n'))
					_, _, _ = sf(payload, true)
				}
			}
		})
	}
}

func TestRFC6587RejectsInvalidOctetCounts(t *testing.T) {
	for _, in := range []string{"-5 abc", "+5 abcdef", "9223372036854775807 x", "0 x", "65537 x"} {
		if _, _, err := rfc6587ScannerSplit([]byte(in), false); err != ErrInvalidOctetCount {
			t.Errorf("%q: got err %v, want ErrInvalidOctetCount", in, err)
		}
	}
}

func TestRFC5424OverlongMsgIdKeepsContent(t *testing.T) {
	line := []byte(`<134>1 2026-11-06T21:41:00.000Z 0ca8d9c7 xplicittrust - configuration_change.asset_isolation_disabled [xplicittrust event_id="2"] {"a":"b"}`)

	for _, f := range []Format{&RFC5424{}, &Automatic{}} {
		p := f.GetParser(line)
		if err := p.Parse(); err != nil {
			t.Fatalf("%T: unexpected error: %v", f, err)
		}
		parts := p.Dump()

		want := map[string]string{
			"hostname":        "0ca8d9c7",
			"app_name":        "xplicittrust",
			"proc_id":         "-",
			"msg_id":          "configuration_change.asset_isola",
			"structured_data": `[xplicittrust event_id="2"]`,
			"message":         `{"a":"b"}`,
		}
		for k, v := range want {
			if parts[k] != v {
				t.Errorf("%T: %s = %q, want %q", f, k, parts[k], v)
			}
		}
	}
}

func TestRFC5424InvalidStructuredDataKeepsMessage(t *testing.T) {
	p := (&RFC5424{}).GetParser([]byte(`<134>1 - host app - - not-sd and message`))
	if err := p.Parse(); err == nil {
		t.Fatal("expected a parser error for missing structured data")
	}
	parts := p.Dump()
	if parts["structured_data"] != "-" || parts["message"] != "not-sd and message" {
		t.Errorf("structured_data = %q, message = %q", parts["structured_data"], parts["message"])
	}
}

func fuzzSeeds(f *testing.F) {
	for _, p := range malformedPayloads {
		f.Add(p)
	}
	f.Add([]byte(`<134>1 2026-11-06T21:41:00.000Z 0ca8d9c7 xplicittrust - configuration_change.asset_isolation_disabled [xplicittrust event_id="2"] {"a":"b"}`))
	f.Add([]byte(`<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8`))
	f.Add([]byte(`<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] An application event`))
	f.Add([]byte(`<34>2006-01-02T15:04:05Z host tag: content`))
}

func fuzzFormat(f *testing.F, fm Format) {
	fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		parseAndDump(fm, data)
		if sf := fm.GetSplitFunc(); sf != nil {
			scanAll(sf, data)
		}
	})
}

func FuzzRFC3164(f *testing.F)   { fuzzFormat(f, &RFC3164{}) }
func FuzzRFC5424(f *testing.F)   { fuzzFormat(f, &RFC5424{}) }
func FuzzRFC6587(f *testing.F)   { fuzzFormat(f, &RFC6587{}) }
func FuzzAutomatic(f *testing.F) { fuzzFormat(f, &Automatic{}) }
