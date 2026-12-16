package ringbuf

import (
	"fmt"
	"io"
	"runtime"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf/internal/sys"
)

// ringReader abstracts reading from a bpf ringbuf.
type ringReader struct {
	prod_pos, cons_pos *atomic.Uintptr

	// Local consumer and producer positions to support reading multiple
	// messages from the ring before committing or reloading shared memory.
	localCons, localProd uintptr

	// mask is the range of valid record start offsets, limited to the first half
	// of the double-mapped data pages.
	mask uintptr

	// data contains the double-mapped data pages of the ringbuf.
	data []byte
}

// newRingReader creates a new ringReader with the given producer and consumer
// pointers and data pages.
func newRingReader(cons_ptr, prod_ptr *atomic.Uintptr, data []byte) *ringReader {
	cons := cons_ptr.Load()
	return &ringReader{
		prod_pos:  prod_ptr,
		cons_pos:  cons_ptr,
		localCons: cons,
		localProd: cons,
		// cap is always a power of two
		mask: uintptr(cap(data)/2 - 1),
		data: data,
	}
}

// To be able to wrap around data, data pages in ring buffers are mapped twice
// in a single contiguous virtual region. Therefore the returned usable size is
// half the size of the mmaped region.
func (rr *ringReader) size() int {
	return cap(rr.data) / 2
}

// The amount of data available to read in the ring buffer. Only tracks
// committed cursors.
func (rr *ringReader) available() int {
	return int(rr.prod_pos.Load() - rr.cons_pos.Load())
}

// commit sets the consumer position in shared kernel memory to the local
// consumer position.
func (rr *ringReader) commit() {
	rr.cons_pos.Store(rr.localCons)
}

// readSample returns the next sample from the ring buffer. data contains the
// sample's bytes, remain is the minimum number of bytes remaining in the
// buffer after this sample.
//
// Returns [errEOR] if the end of the ring is reached. Any other errors indicate
// an integrity issue with the ring and are unrecoverable, meaning the ring
// should not be used further.
//
// If data and err are nil, the sample was discarded by the producer.
//
// [ringReader.commit] must be called to advance the consumer position after
// every nil error, even if data is nil.
func (rr *ringReader) readSample() (data []byte, remain int, err error) {
	cons := rr.localCons
	prod := rr.localProd
	if prod == cons {
		// Read kernel memory once per batch to avoid TOCTOU and unnecessary
		// synchronization while draining already-observed samples.
		prod = rr.prod_pos.Load()
		rr.localProd = prod
	}

	remaining := prod - cons
	if remaining == 0 {
		return nil, 0, errEOR
	} else if remaining < sys.BPF_RINGBUF_HDR_SZ {
		return nil, 0, fmt.Errorf("read record header: %w", io.ErrUnexpectedEOF)
	}

	// read the len field of the header atomically to ensure a happens before
	// relationship with the xchg in the kernel. Without this we may see len
	// without BPF_RINGBUF_BUSY_BIT before the written data is visible.
	// See https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/ringbuf.c#L484
	start := cons & rr.mask
	header := ringbufHeader{}

retry:
	header.Len = atomic.LoadUint32((*uint32)(unsafe.Pointer(&rr.data[start])))
	if header.isBusy() {
		// Sample has not been committed by the bpf program yet but should be
		// soon. Busypoll without advancing the consumer position.

		// Yield the OS thread to give other goroutines a chance to run. The bpf
		// side is copying memory into the sample.
		runtime.Gosched()

		goto retry
	}

	cons += sys.BPF_RINGBUF_HDR_SZ
	remaining -= sys.BPF_RINGBUF_HDR_SZ

	aligned := uintptr(header.dataLenAligned())
	if remaining < aligned {
		return nil, 0, fmt.Errorf("read sample data: %w", io.ErrUnexpectedEOF)
	}

	start = cons & rr.mask
	cons += aligned
	remaining -= aligned

	rr.localCons = cons

	if remaining == 0 {
		// Refresh prod_pos before reporting an empty ring so callers using
		// remain == 0 to end a batch observe records submitted mid-batch.
		prod := rr.prod_pos.Load()
		rr.localProd = prod
		remaining = prod - cons
	}

	remain = int(remaining)
	data = rr.data[start : start+uintptr(header.dataLen())]

	if header.isDiscard() {
		// Ringbuf space was reserved but then discarded. The consumer needs to
		// advance, but the sample data should not be returned.
		return nil, remain, nil
	}

	return data, remain, nil
}
