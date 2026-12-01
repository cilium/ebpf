package btf

import (
	"testing"

	"github.com/go-quicktest/qt"
)

func countTypes(typs ...Type) int {
	i := 0
	visited := make(map[Type]struct{})
	for _, typ := range typs {
		for range postorder(typ, visited) {
			i++
		}
	}
	return i
}

func TestDedupSKBuff(t *testing.T) {
	vmlinux := vmlinuxTestdataBytes(t)
	spec, err := loadRawSpec(vmlinux, nil)
	qt.Assert(t, qt.IsNil(err))

	var skBuffOne *Struct
	qt.Assert(t, qt.IsNil(spec.TypeByName("sk_buff", &skBuffOne)))

	skbCount := countTypes(skBuffOne)

	spec = spec.Copy()
	var skBuffTwo *Struct
	qt.Assert(t, qt.IsNil(spec.TypeByName("sk_buff", &skBuffTwo)))

	deduper := newDeduper()

	types := []Type{skBuffOne, skBuffTwo}
	for i, typ := range types {
		types[i], err = deduper.deduplicate(typ)
	}
	qt.Assert(t, qt.IsNil(err))

	dedupedCount := countTypes(types...)
	qt.Assert(t, qt.Equals(skbCount, dedupedCount), qt.Commentf("Expected deduplicated sk_buff to have same number of types as original"))
}

func BenchmarkDeduplicateSKBuff(b *testing.B) {
	b.ReportAllocs()

	vmlinux := vmlinuxTestdataBytes(b)
	base, err := loadRawSpec(vmlinux, nil)
	qt.Assert(b, qt.IsNil(err))

	// Obtain b.N unique copies of sk_buff.
	types := make([]Type, 0, b.N)
	for range b.N {
		var skb *Struct
		if err := base.Copy().TypeByName("sk_buff", &skb); err != nil {
			b.Fatal(err)
		}
		types = append(types, skb)
	}

	dedup := newDeduper()

	b.ResetTimer()

	for i := range b.N {
		if _, err := dedup.deduplicate(types[i]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDeduplicateVMLinux(b *testing.B) {
	b.ReportAllocs()

	vmlinux := vmlinuxTestdataBytes(b)
	base, err := loadRawSpec(vmlinux, nil)
	qt.Assert(b, qt.IsNil(err))

	var types [][]Type
	for range b.N {
		var specTypes []Type
		for typ := range base.Copy().All() {
			specTypes = append(specTypes, typ)
		}
		types = append(types, specTypes)
	}

	dedup := newDeduper()

	b.ResetTimer()

	for i := range b.N {
		for _, typ := range types[i] {
			if _, err := dedup.deduplicate(typ); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func TestDedupHashArrayElementType(t *testing.T) {
	d := newDeduper()
	index := &Int{Name: "int", Size: 4}
	chars := &Array{Index: index, Type: &Int{Name: "char", Size: 1}, Nelems: 4}
	longs := &Array{Index: index, Type: &Int{Name: "long", Size: 8}, Nelems: 4}

	charsHash, err := d.hash(chars, -1)
	qt.Assert(t, qt.IsNil(err))
	longsHash, err := d.hash(longs, -1)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Not(qt.Equals(charsHash, longsHash)))
}
