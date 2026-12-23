# Testing Programs

{{ linux_version("4.12", "BPF_PROG_RUN was introduced in Linux 4.12, with support for additional program types added in later kernels.") }}

{{ proj }} wraps the kernel's `BPF_PROG_RUN` (historically `BPF_PROG_TEST_RUN`)
syscall on {{ godoc('Program') }}, letting you execute supported eBPF Programs
directly from `go test` without attaching them to live hooks or generating real
traffic.

Not every program type supports `BPF_PROG_RUN`, and input requirements vary by
hook. See the [Linux `BPF_PROG_RUN`
documentation](https://docs.kernel.org/bpf/bpf_prog_run.html) for the list of
supported program types and expected contexts. If the running kernel doesn't
support running a given Program type, `Test`, `Run` and `Benchmark` return an
error wrapping {{ godoc('ErrNotSupported') }}.

## Dry-Running with {{ godoc('Program.Test', short=True) }}

{{ godoc('Program.Test') }} is the quickest way to run a Program against a byte
slice (such as a packet) and inspect its return value and modified output:

{{ go_example('DocProgramTest', title='Dry-run an XDP Program with Program.Test') }}

`Test` allocates a padded output buffer automatically (to accommodate helpers
like `bpf_xdp_adjust_head` and older kernels that ignore `data_size_out`) and
slices it down to the length written by the kernel.

!!! note ""
    For XDP and SKB programs, the kernel expects at least 14 bytes of input
    data (an Ethernet header). Shorter inputs fail with `EINVAL`.

## Full Control with {{ godoc('Program.Run', short=True) }}

Use {{ godoc('Program.Run') }} with {{ godoc('RunOptions') }} when you need to
pass a custom context, pre-allocate output buffers, pin execution to a specific
CPU, or pass `BPF_PROG_RUN` flags (such as `BPF_F_TEST_XDP_LIVE_FRAMES` with
`BatchSize`):

{{ go_example('DocProgramRun', title='Pass packet data and xdp_md context to Program.Run') }}

A few details to keep in mind when using `Run`:

- **Output buffer sizing**: Unlike `Test`, you allocate `DataOut` yourself.
  `Run` reslices `opts.DataOut` in place to the number of bytes written, and
  panics if the kernel writes past `cap(DataOut)`. Leave headroom if your
  Program can grow the packet.
- **Context marshaling**: `Context` and `ContextOut` are encoded/decoded with
  `encoding/binary` in host byte order. For `Syscall` programs, Linux rejects a
  non-nil `ctx_out` and writes results back into `ctx_in`; {{ proj }} hides
  this quirk and decodes into `ContextOut` as long as both have the same size.
- **Retries on `EINTR`**: `Run` automatically retries if the syscall is
  interrupted by a signal, so `Repeat` acts as a minimum iteration count.

## Benchmarking with {{ godoc('Program.Benchmark', short=True) }}

{{ godoc('Program.Benchmark') }} runs the Program `repeat` times inside the
kernel and returns the last return value along with the kernel-measured average
duration per run:

{{ go_example('DocProgramBenchmark', title='Benchmark a BPF Program with testing.B') }}

The `reset` callback parameter (and `RunOptions.Reset`) is deprecated in favor
of reporting the kernel duration via `b.ReportMetric(..., "ns/op")`.

There are two important caveats when combining `Program.Benchmark` with Go's
`testing.B`:

- **Don't use `b.StopTimer()` / `b.StartTimer()` around `Benchmark`**: If
  you're measuring Go code surrounding the BPF run (like reading ringbuf events
  or unmarshaling results), stopping and starting the timer around
  `Program.Benchmark` breaks Go's benchmark calibration and can result in huge
  `b.N` values that never finish. Measure the Go spans manually with
  `time.Since` and report them via `b.ReportMetric`.
- **Slowdown with `repeat > 1`**: Calling `Benchmark` with `repeat > 1` can
  block orders of magnitude longer than `repeat == 1` (milliseconds instead of
  microseconds) because the kernel lacks a fast path when multiple iterations
  are requested.

## Tips for eBPF Unit Tests

- Combine `Program.Test`/`Run` with [Global
  Variables](../concepts/global-variables.md) (to configure runtime constants
  before loading) and [Maps](../concepts/maps.md) (to seed `MapSpec.Contents` or
  check map mutations after a run).
- Check `errors.Is(err, ebpf.ErrNotSupported)` and call `t.Skip` so your test
  suite stays green on older kernels.
- Loading and running eBPF programs requires privileges (`go test -exec sudo
  ./...`). To run tests without sudo or against different kernel versions,
  consider [vimto](https://github.com/go-vimto/vimto) (`vimto -- go test
  ./...`).
