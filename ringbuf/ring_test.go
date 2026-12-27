package ringbuf

import (
	"sync/atomic"
	"testing"

	"github.com/go-quicktest/qt"

	"github.com/cilium/ebpf/internal"
)

func TestRingReaderBatchProducerLoad(t *testing.T) {
	const (
		ringSize  = 128
		recordLen = 1
		step      = ringbufHeaderSize + 8
	)

	// Start one record below uintptr wraparound so advancing past record #1
	// wraps across ^uintptr(0) -> 0.
	base := ^uintptr(0) - uintptr(step) + 1

	// Double-mapped backing buffer layout: 2 * ringSize bytes.
	buf := make([]byte, 2*ringSize)
	for i := range 6 {
		off := int((base + uintptr(i*step)) & uintptr(ringSize-1))
		internal.NativeEndian.PutUint32(buf[off:], recordLen)
		buf[off+ringbufHeaderSize] = byte(i + 1)
	}
	copy(buf[ringSize:], buf[:ringSize])

	var cons, prod atomic.Uintptr
	cons.Store(base)
	prod.Store(base + uintptr(3*step))
	rr := newRingReader(&cons, &prod, buf)

	// Record #1: loads prod_pos (3 records) and caches it.
	data, remain, err := rr.readSample()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.DeepEquals(data, []byte{1}))
	qt.Assert(t, qt.Equals(remain, 2*step))

	// Publish records #4 and #5 while draining the cached snapshot.
	prod.Store(base + uintptr(5*step))

	// Record #2: intermediate read uses cached localProd without reloading.
	data, remain, err = rr.readSample()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.DeepEquals(data, []byte{2}))
	qt.Assert(t, qt.Equals(remain, step))

	// Record #3: catches up to cached localProd, so readSample refreshes
	// prod_pos before reporting remain and observes records #4 and #5.
	data, remain, err = rr.readSample()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.DeepEquals(data, []byte{3}))
	qt.Assert(t, qt.Equals(remain, 2*step))

	// commit preserves localProd so per-sample commit callers (Reader.ReadInto)
	// keep using the cached producer snapshot until it is drained.
	rr.commit()
	prod.Store(base + uintptr(6*step))

	// Record #4: uses cached localProd (5*step) without reloading prod_pos.
	data, remain, err = rr.readSample()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.DeepEquals(data, []byte{4}))
	qt.Assert(t, qt.Equals(remain, step))

	// Record #5: catches up to cached localProd (5*step), refreshes prod_pos,
	// and observes record #6.
	data, remain, err = rr.readSample()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.DeepEquals(data, []byte{5}))
	qt.Assert(t, qt.Equals(remain, step))

	data, remain, err = rr.readSample()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.DeepEquals(data, []byte{6}))
	qt.Assert(t, qt.Equals(remain, 0))

	_, _, err = rr.readSample()
	qt.Assert(t, qt.ErrorIs(err, errEOR))
}
