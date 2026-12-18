package cowrie

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
)

// A typical line already fits in the reader's buffer. Reading it should not
// grow a second byte buffer one byte at a time.
func TestCommonLineReusesReaderBuffer(t *testing.T) {
	input := strings.Repeat("a", 240) + "\n"
	src := strings.NewReader(input)
	br := bufio.NewReaderSize(src, 1024)
	allocs := testing.AllocsPerRun(100, func() {
		src.Reset(input)
		br.Reset(src)
		line, err := readLineBounded(br, 1024)
		if err != nil || !line.terminated || len(line.data) != 240 {
			panic("invalid line")
		}
	})
	if allocs != 0 {
		t.Fatalf("allocations per in-buffer line = %g, want 0", allocs)
	}
}

func TestBoundedLineAcrossBufferFragments(t *testing.T) {
	const max = 32
	for _, tc := range []struct {
		input                string
		size                 int64
		oversize, terminated bool
	}{
		{strings.Repeat("a", max) + "\n", max, false, true},
		{strings.Repeat("b", max), max, false, false},
		{strings.Repeat("c", max+1) + "\n", max + 1, true, true},
		{strings.Repeat("d", max+1), max + 1, true, false},
		{"\n", 0, false, true}, {"", 0, false, false},
	} {
		r := bufio.NewReaderSize(strings.NewReader(tc.input), 16)
		c, err := readLineBounded(r, max)
		if (tc.terminated && err != nil) || (!tc.terminated && err != io.EOF) || c.length != tc.size || c.oversized != tc.oversize || c.terminated != tc.terminated {
			t.Fatalf("input len=%d: got %+v, %v", len(tc.input), c, err)
		}
		if tc.oversize && len(c.data) != 0 || !tc.oversize && string(c.data) != strings.TrimSuffix(tc.input, "\n") {
			t.Fatalf("retained data differs for len=%d", len(tc.input))
		}
	}
}

func BenchmarkCowrieReadShortLines(b *testing.B) {
	const lines = 256
	data := bytes.Repeat([]byte(strings.Repeat("a", 240)+"\n"), lines)
	src := bytes.NewReader(data)
	br := bufio.NewReaderSize(src, 262144)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		src.Reset(data)
		br.Reset(src)
		for range lines {
			if c, err := readLineBounded(br, maxLineBytes); err != nil || len(c.data) != 240 {
				b.Fatal(err)
			}
		}
	}
}
