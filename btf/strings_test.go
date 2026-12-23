package btf

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/go-quicktest/qt"
)

func TestStringTable(t *testing.T) {
	const in = "\x00one\x00two\x00"
	const splitIn = "three\x00four\x00"

	st, err := readStringTable(strings.NewReader(in), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Parse string table of split BTF
	split, err := readStringTable(strings.NewReader(splitIn), st)
	if err != nil {
		t.Fatal(err)
	}

	testcases := []struct {
		offset uint32
		want   string
	}{
		{0, ""},
		{1, "one"},
		{5, "two"},
		{9, "three"},
		{15, "four"},
	}

	for _, tc := range testcases {
		have, err := split.Lookup(tc.offset)
		if err != nil {
			t.Errorf("Offset %d: %s", tc.offset, err)
			continue
		}

		if have != tc.want {
			t.Errorf("Offset %d: want %s but have %s", tc.offset, tc.want, have)
		}
	}

	if _, err := st.Lookup(2); err == nil {
		t.Error("No error when using offset pointing into middle of string")
	}

	// Make sure we reject bogus tables
	_, err = readStringTable(strings.NewReader("\x00one"), nil)
	if err == nil {
		t.Fatal("Accepted non-terminated string")
	}

	_, err = readStringTable(strings.NewReader("one\x00"), nil)
	if err == nil {
		t.Fatal("Accepted non-empty first item")
	}
}

func TestEmptyStringTable(t *testing.T) {
	empty, err := newStringTable(nil, nil)
	qt.Assert(t, qt.IsNil(err))
	str, err := empty.Lookup(0)
	qt.Assert(t, qt.IsNil(err), qt.Commentf("Can't lookup empty string"))
	qt.Assert(t, qt.Equals(str, ""), qt.Commentf("Empty string lookup returned %q", str))
	_, err = empty.Lookup(1)
	qt.Assert(t, qt.IsNotNil(err))
}

func TestStringTableContains(t *testing.T) {
	const table = "\x00one\x00two\x00"

	for str, want := range map[string]bool{
		"one":   true,
		"two":   true,
		"wo":    false,
		"tw":    false,
		"three": false,
	} {
		got, err := stringTableContains(bufio.NewReader(strings.NewReader(table)), str)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(got, want), qt.Commentf("string %q", str))
	}

	_, err := stringTableContains(bufio.NewReader(strings.NewReader("\x00one")), "one")
	qt.Assert(t, qt.IsNotNil(err))

	// Ensure the whole input isn't slurped into memory.
	r := io.MultiReader(
		strings.NewReader(table),
		iotest.ErrReader(errors.New("read past match")),
	)

	found, err := stringTableContains(bufio.NewReader(r), "two")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(found))
}

func TestStringTableContainsAllocations(t *testing.T) {
	table := "\x00" + strings.Repeat("one\x00", 1000) + "two\x00"

	sr := strings.NewReader(table)
	// Small buffer to force bufio.Reader to refill it during scanning, as it
	// would on a real vmlinux.
	br := bufio.NewReaderSize(sr, 128)

	allocs := testing.AllocsPerRun(1, func() {
		sr.Reset(table)

		found, err := stringTableContains(br, "two")
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			t.Fatal("Last string in table not found")
		}
	})
	qt.Assert(t, qt.Equals(allocs, 0))
}

func TestStringTableBuilder(t *testing.T) {
	stb := newStringTableBuilder(0)

	_, err := readStringTable(bytes.NewReader(stb.AppendEncoded(nil)), nil)
	qt.Assert(t, qt.IsNil(err), qt.Commentf("Can't parse string table"))

	_, err = stb.Add("foo\x00bar")
	qt.Assert(t, qt.IsNotNil(err))

	empty, err := stb.Add("")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(empty, 0), qt.Commentf("The empty string is not at index 0"))

	foo1, _ := stb.Add("foo")
	foo2, _ := stb.Add("foo")
	qt.Assert(t, qt.Equals(foo1, foo2), qt.Commentf("Adding the same string returns different offsets"))

	table := stb.AppendEncoded(nil)
	if n := bytes.Count(table, []byte("foo")); n != 1 {
		t.Fatalf("Marshalled string table contains foo %d times instead of once", n)
	}

	_, err = readStringTable(bytes.NewReader(table), nil)
	qt.Assert(t, qt.IsNil(err), qt.Commentf("Can't parse string table"))
}

func BenchmarkStringTableZeroLookup(b *testing.B) {
	strings := vmlinuxTestdataSpec(b).strings()

	for b.Loop() {
		s, err := strings.Lookup(0)
		if err != nil {
			b.Fatal(err)
		}
		if s != "" {
			b.Fatal("0 is not the empty string")
		}
	}
}
