//go:build linux

package examples

import (
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
)

func DocNewMap() {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "my_map",
		Type:       ebpf.Hash,
		KeySize:    4,
		ValueSize:  8,
		MaxEntries: 1024,
	})
	if err != nil {
		panic(err)
	}
	defer m.Close()
}

func DocMapCRUD(m *ebpf.Map) {
	key := uint32(42)

	// Put creates the entry or overwrites an existing one.
	if err := m.Put(key, uint64(1)); err != nil {
		panic(err)
	}

	// Update lets you pass explicit flags such as UpdateNoExist or UpdateExist.
	if err := m.Update(key, uint64(2), ebpf.UpdateExist); err != nil {
		panic(err)
	}

	var value uint64
	if err := m.Lookup(key, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			fmt.Println("key not found")
			return
		}
		panic(err)
	}

	if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		panic(err)
	}
}

func DocMapIterate(m *ebpf.Map) {
	var (
		key   uint32
		value uint64
	)

	iter := m.Iterate()
	for iter.Next(&key, &value) {
		fmt.Println(key, value)
	}

	// Always check Err() after the loop. Next() returns false both when
	// iteration completes and when an error occurs.
	if err := iter.Err(); err != nil {
		panic(err)
	}
}

func DocMapBatchLookup(m *ebpf.Map) {
	keys := make([]uint32, 64)
	values := make([]uint64, 64)

	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookup(&cursor, keys, values, nil)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			panic(err)
		}

		for i := range n {
			fmt.Println(keys[i], values[i])
		}

		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		}
	}
}

func DocMapPerCPU(m *ebpf.Map) {
	// Passing a pointer to a slice allocates one element per possible CPU.
	var values []uint64
	if err := m.Lookup(uint32(0), &values); err != nil {
		panic(err)
	}

	var total uint64
	for _, v := range values {
		total += v
	}
	fmt.Println(total)
}

func DocMapPinByName(spec *ebpf.CollectionSpec) {
	pinPath := "/sys/fs/bpf/my_app"
	if err := os.MkdirAll(pinPath, os.ModePerm); err != nil {
		panic(err)
	}

	spec.Maps["my_map"].Pinning = ebpf.PinByName

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: pinPath,
		},
	})
	if err != nil {
		panic(err)
	}
	defer coll.Close()
}
