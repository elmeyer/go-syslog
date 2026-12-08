package format

import (
	"bufio"
	"bytes"
	"errors"
	"strconv"

	"gopkg.in/mcuadros/go-syslog.v2/internal/syslogparser/rfc5424"
)

// MaxOctetCount is the largest frame length accepted in an RFC6587 octet-counted frame.
// Larger frames could never fit into the scanner buffer.
const MaxOctetCount = bufio.MaxScanTokenSize

var ErrInvalidOctetCount = errors.New("invalid RFC6587 octet count")

type RFC6587 struct{}

func (f *RFC6587) GetParser(line []byte) LogParser {
	return &parserWrapper{rfc5424.NewParser(line)}
}

func (f *RFC6587) GetSplitFunc() bufio.SplitFunc {
	return rfc6587ScannerSplit
}

// parseOctetCount parses an RFC6587 MSG-LEN (NONZERO-DIGIT *DIGIT).
// ok is false if b is not a plain decimal number in [1, MaxOctetCount].
func parseOctetCount(b []byte) (length int, ok bool) {
	if len(b) == 0 || b[0] < '1' || b[0] > '9' {
		return 0, false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(string(b), 10, 32)
	if err != nil || n > MaxOctetCount {
		return 0, false
	}
	return int(n), true
}

func rfc6587ScannerSplit(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}

	if i := bytes.IndexByte(data, ' '); i > 0 {
		length, ok := parseOctetCount(data[0:i])
		if !ok {
			if data[0] == '<' {
				// Assume this frame uses non-transparent-framing
				return len(data), data, nil
			}
			return 0, nil, ErrInvalidOctetCount
		}
		end := length + i + 1
		if len(data) >= end {
			// Return the frame with the length removed
			return end, data[i+1 : end], nil
		}
	}

	// Request more data
	return 0, nil, nil
}
