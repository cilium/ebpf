//go:build linux

package examples

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"
)

func DocProgramTest(t *testing.T, prog *ebpf.Program) {
	// XDP and SKB programs expect at least a 14-byte Ethernet header.
	in := make([]byte, 14)

	ret, out, err := prog.Test(in)
	if errors.Is(err, ebpf.ErrNotSupported) {
		t.Skip("BPF_PROG_RUN not supported for this program type")
	}
	if err != nil {
		t.Fatal(err)
	}

	// XDP_PASS == 2
	if ret != 2 {
		t.Fatalf("expected XDP_PASS (2), got %d", ret)
	}
	if len(out) != len(in) {
		t.Fatalf("unexpected output length %d", len(out))
	}
}

func DocProgramRun(t *testing.T, prog *ebpf.Program) {
	// Layout matches struct xdp_md in <linux/bpf.h>.
	type xdpMD struct {
		Data           uint32
		DataEnd        uint32
		DataMeta       uint32
		IngressIfindex uint32
		RxQueueIndex   uint32
		EgressIfindex  uint32
	}

	pkt := make([]byte, 64)
	ctxOut := xdpMD{}
	opts := ebpf.RunOptions{
		Data:       pkt,
		DataOut:    make([]byte, len(pkt)+64),
		Context:    &xdpMD{DataEnd: uint32(len(pkt))},
		ContextOut: &ctxOut,
	}

	ret, err := prog.Run(&opts)
	if errors.Is(err, ebpf.ErrNotSupported) {
		t.Skip("BPF_PROG_RUN not supported")
	}
	if err != nil {
		t.Fatal(err)
	}

	// opts.DataOut is resliced in place to the number of bytes written.
	t.Logf("ret=%d out=%d bytes data_end=%d", ret, len(opts.DataOut), ctxOut.DataEnd)
}

func DocProgramBenchmark(b *testing.B, prog *ebpf.Program) {
	pkt := make([]byte, 14)

	ret, duration, err := prog.Benchmark(pkt, b.N, nil)
	if errors.Is(err, ebpf.ErrNotSupported) {
		b.Skip("BPF_PROG_RUN not supported")
	}
	if err != nil {
		b.Fatal(err)
	}
	if ret != 2 {
		b.Fatalf("expected XDP_PASS (2), got %d", ret)
	}

	// Report the kernel-measured average per-run duration instead of wall time.
	b.ReportMetric(float64(duration.Nanoseconds()), "ns/op")
}
