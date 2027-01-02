package btf

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"

	"github.com/cilium/ebpf/internal"

	"github.com/go-quicktest/qt"
)

func TestParseExtInfoBigRecordSize(t *testing.T) {
	rd := strings.NewReader("\xff\xff\xff\xff\x00\x00\x00\x000709171295166016")
	table, err := readStringTable(bytes.NewReader([]byte{0}), nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := parseFuncInfos(rd, internal.NativeEndian, table); err == nil {
		t.Error("Parsing func info with large record size doesn't return an error")
	}

	if _, err := parseLineInfos(rd, internal.NativeEndian, table); err == nil {
		t.Error("Parsing line info with large record size doesn't return an error")
	}
}

func BenchmarkParseLineInfoRecords(b *testing.B) {
	size := uint32(binary.Size(bpfLineInfo{}))
	count := uint32(4096)
	buf := make([]byte, size*count)

	b.ReportAllocs()

	for b.Loop() {
		parseLineInfoRecords(bytes.NewReader(buf), internal.NativeEndian, size, count, true)
	}
}

func TestParseLineInfoRecordsAllocations(t *testing.T) {
	size := uint32(binary.Size(bpfLineInfo{}))
	count := uint32(4096)
	buf := make([]byte, size*count)

	allocs := testing.AllocsPerRun(5, func() {
		parseLineInfoRecords(bytes.NewReader(buf), internal.NativeEndian, size, count, true)
	})

	// 9 is the number of allocations on go 1.26
	// what we want to test is that we are not allocating
	// once per record
	qt.Assert(t, qt.IsTrue(allocs <= 9))
}

func TestParseBTFExtCOREHeader(t *testing.T) {
	bo := internal.NativeEndian
	baseSize := uint32(binary.Size(btfExtHeader{}))

	t.Run("no CORE header", func(t *testing.T) {
		hdr := &btfExtHeader{
			Magic:   btfMagic,
			Version: 1,
			HdrLen:  baseSize,
		}
		core, err := parseBTFExtCOREHeader(bytes.NewReader(nil), bo, hdr)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNil(core))
	})

	t.Run("truncated CORE header", func(t *testing.T) {
		hdr := &btfExtHeader{
			Magic:   btfMagic,
			Version: 1,
			HdrLen:  baseSize + 4,
		}
		payload := make([]byte, 8)
		core, err := parseBTFExtCOREHeader(bytes.NewReader(payload), bo, hdr)
		qt.Assert(t, qt.IsNotNil(err))
		qt.Assert(t, qt.IsNil(core))
	})

	t.Run("valid CORE header", func(t *testing.T) {
		hdr := &btfExtHeader{
			Magic:   btfMagic,
			Version: 1,
			HdrLen:  baseSize + uint32(binary.Size(btfExtCOREHeader{})),
		}
		want := btfExtCOREHeader{COREReloOff: 64, COREReloLen: 32}
		raw, err := binary.Append(nil, bo, want)
		qt.Assert(t, qt.IsNil(err))

		core, err := parseBTFExtCOREHeader(bytes.NewReader(raw), bo, hdr)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.DeepEquals(core, &want))
	})

	t.Run("extended header", func(t *testing.T) {
		hdr := &btfExtHeader{
			Magic:   btfMagic,
			Version: 1,
			HdrLen:  baseSize + uint32(binary.Size(btfExtCOREHeader{})) + 8,
		}
		want := btfExtCOREHeader{COREReloOff: 128, COREReloLen: 16}
		raw, err := binary.Append(nil, bo, want)
		qt.Assert(t, qt.IsNil(err))
		raw = append(raw, make([]byte, 8)...)

		core, err := parseBTFExtCOREHeader(bytes.NewReader(raw), bo, hdr)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.DeepEquals(core, &want))
	})
}

func TestLoadExtInfosWithoutCOREHeader(t *testing.T) {
	bo := internal.NativeEndian

	b, err := NewBuilder(nil, nil)
	qt.Assert(t, qt.IsNil(err))

	funcTypeID, err := b.Add(&Func{
		Name:    "test_prog",
		Linkage: GlobalFunc,
		Type:    &FuncProto{Return: &Void{}},
	})
	qt.Assert(t, qt.IsNil(err))

	secNameOff, err := b.addString("xdp")
	qt.Assert(t, qt.IsNil(err))
	fileNameOff, err := b.addString("prog.c")
	qt.Assert(t, qt.IsNil(err))
	lineOff, err := b.addString("return XDP_PASS;")
	qt.Assert(t, qt.IsNil(err))

	rawBTF, err := b.Marshal(nil, nil)
	qt.Assert(t, qt.IsNil(err))
	spec, err := loadRawSpec(rawBTF, nil)
	qt.Assert(t, qt.IsNil(err))

	var funcBuf bytes.Buffer
	qt.Assert(t, qt.IsNil(binary.Write(&funcBuf, bo, FuncInfoSize)))
	qt.Assert(t, qt.IsNil(binary.Write(&funcBuf, bo, btfExtInfoSec{SecNameOff: secNameOff, NumInfo: 1})))
	qt.Assert(t, qt.IsNil(binary.Write(&funcBuf, bo, bpfFuncInfo{InsnOff: 0, TypeID: funcTypeID})))

	var lineBuf bytes.Buffer
	qt.Assert(t, qt.IsNil(binary.Write(&lineBuf, bo, LineInfoSize)))
	qt.Assert(t, qt.IsNil(binary.Write(&lineBuf, bo, btfExtInfoSec{SecNameOff: secNameOff, NumInfo: 1})))
	qt.Assert(t, qt.IsNil(binary.Write(&lineBuf, bo, bpfLineInfo{
		InsnOff:     0,
		FileNameOff: fileNameOff,
		LineOff:     lineOff,
		LineCol:     (1 << bpfLineShift) | 1,
	})))

	hdr := btfExtHeader{
		Magic:       btfMagic,
		Version:     1,
		HdrLen:      uint32(binary.Size(btfExtHeader{})),
		FuncInfoOff: 0,
		FuncInfoLen: uint32(funcBuf.Len()),
		LineInfoOff: uint32(funcBuf.Len()),
		LineInfoLen: uint32(lineBuf.Len()),
	}

	var extBuf bytes.Buffer
	qt.Assert(t, qt.IsNil(binary.Write(&extBuf, bo, hdr)))
	extBuf.Write(funcBuf.Bytes())
	extBuf.Write(lineBuf.Bytes())

	ext, err := loadExtInfos(bytes.NewReader(extBuf.Bytes()), bo, spec)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.HasLen(ext.Funcs["xdp"], 1))
	qt.Assert(t, qt.Equals(ext.Funcs["xdp"][0].Func.Name, "test_prog"))
	qt.Assert(t, qt.HasLen(ext.Lines["xdp"], 1))
	qt.Assert(t, qt.IsNil(ext.CORERelos))
}

func TestBTFExtHeaderStartOffsetsNoWrap(t *testing.T) {
	hdr := &btfExtHeader{
		HdrLen:      32,
		FuncInfoOff: math.MaxUint32 - 15,
		LineInfoOff: math.MaxUint32 - 7,
	}
	core := &btfExtCOREHeader{
		COREReloOff: math.MaxUint32 - 3,
	}

	qt.Assert(t, qt.Equals(hdr.funcInfoStart(), int64(hdr.HdrLen)+int64(hdr.FuncInfoOff)))
	qt.Assert(t, qt.Equals(hdr.lineInfoStart(), int64(hdr.HdrLen)+int64(hdr.LineInfoOff)))
	qt.Assert(t, qt.Equals(hdr.coreReloStart(core), int64(hdr.HdrLen)+int64(core.COREReloOff)))
}
