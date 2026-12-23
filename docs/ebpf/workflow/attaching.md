# Attaching Programs

Loading a Program puts its bytecode into the kernel, but it won't execute until
it's attached to a hook (see [Loading Objects](loader.md)). Package
[`link`](https://pkg.go.dev/github.com/cilium/ebpf/link) provides Go APIs for
attaching Programs and managing those attachments.

For an overview of Linux eBPF hook types and what each one can do, see
[docs.ebpf.io](https://docs.ebpf.io/linux/program-type/).

## The {{ godoc('link/Link') }} Interface

{{ linux_version("5.7", "Pinnable bpf_link objects were introduced in Linux 5.7.") }}

Most functions in package `link` return a {{ godoc('link/Link') }}. Where the
kernel supports it, {{ proj }} uses `bpf_link`. On older kernels, some functions
fall back to legacy mechanisms: {{ godoc('link/AttachCgroup') }} falls back to
`BPF_PROG_ATTACH`, and single kprobes, uprobes and tracepoints fall back to perf
events or tracefs. Others (like {{ godoc('link/AttachXDP') }} or {{
godoc('link/AttachTCX') }}) require `bpf_link` support and don't have a legacy
fallback.

Here's attaching an XDP Program to `eth0`:

{{ go_example('DocAttachXDP', title='Attach an XDP Program to a network interface') }}

The `Link` interface exposes the common lifecycle operations:

- {{ godoc('link/Link.Close', short=True) }} releases resources and detaches the
  Program unless the Link is pinned or referenced elsewhere.
- {{ godoc('link/Link.Pin', short=True) }} and
  {{ godoc('link/Link.Unpin', short=True) }} manage bpffs pins. Reopen a pinned
  Link with {{ godoc('link/LoadPinnedLink') }}, or open an existing Link by ID
  with {{ godoc('link/NewFromID') }}.
- {{ godoc('link/Link.Update', short=True) }} atomically replaces the attached
  Program in place (unless the Link is [defunct](#defunct-links)).
- {{ godoc('link/Link.Detach', short=True) }} detaches the Program even if
  other references or pins remain (still call `Close()` afterwards).
- {{ godoc('link/Link.Info', short=True) }} returns a {{ godoc('link/Info') }}
  with hook-specific accessors like `info.XDP()` or `info.TCX()`.

Not every hook or legacy fallback supports every method. For example, legacy
Links can't be pinned, and tracing Links can't be updated. Unsupported
operations return an error wrapping {{ godoc('link/ErrNotSupported') }}.

!!! note ""
    Closing a Program's file descriptor doesn't detach it, and pinning a
    Program doesn't keep its Link alive. Pin the Link itself if you want the
    attachment to outlive your process. See [Object
    Lifecycle](../concepts/object-lifecycle.md) for details on GC, pins and legacy links.

### Defunct Links

A `bpf_link` becomes **defunct** when it's detached while references to it still
exist (an open file descriptor or a bpffs pin). This happens either when the
target disappears (for example, a network interface, cgroup or network namespace
is destroyed) or when {{ godoc('link/Link.Detach') }} is called explicitly.

A defunct Link stays alive in the kernel (and remains pinned in bpffs) until all
open file descriptors are closed and any pins are removed. It can't be
re-attached: calling {{ godoc('link/Link.Update') }} fails (typically with
`ENOLINK`), and {{ godoc('link/Link.Info') }} reports a zeroed target (such as
`Ifindex == 0` or `CgroupId == 0`).

If your application pins Links across restarts or attaches to short-lived
targets like container interfaces or cgroups, clean up defunct Links by
unpinning and closing them, then attach a fresh Link if needed.

## Load-Time vs. Link-Time Targets

A Program's type and attach type are usually derived from its ELF [section
name](../concepts/section-naming.md), but putting a target in `SEC(...)` doesn't attach the
Program for you. Whether a target is set when loading or when attaching comes
down to what the verifier needs: hooks with a fixed context (like XDP, cgroups
or kprobes) can be verified without knowing the target up front, whereas
BTF-based hooks need the specific target at load time so the verifier can check
its function signature and context layout.

- **Link-time targets**: Most attach functions take the target at attach time,
  such as an interface index ({{ godoc('link/AttachXDP') }},
  {{ godoc('link/AttachTCX') }}, {{ godoc('link/AttachNetkit') }}), cgroup path
  ({{ godoc('link/AttachCgroup') }}), or symbol/tracepoint name
  ({{ godoc('link/Kprobe') }}, {{ godoc('link/Tracepoint') }}).
- **Load-time targets**: BTF-based hooks (`fentry`, `fexit`, `fsession`,
  `fmod_ret`, `tp_btf`, LSM and iterators) resolve their target via
  {{ godoc('ProgramSpec.AttachTo') }} at load time, then attach using
  {{ godoc('link/AttachTracing') }}, {{ godoc('link/AttachLSM') }} (use
  `AttachCgroup` for `AttachLSMCgroup`), or {{ godoc('link/AttachIter') }}.
- **Targeting another Program**: Tracing another Program with `fentry`/`fexit`
  uses {{ godoc('ProgramSpec.AttachTarget') }} and `AttachTo` at load time. For
  {{ godoc('link/AttachFreplace') }}, you can either pass `targetProg` and
  `name` at link time, or set them on the `ProgramSpec` at load time and pass
  `nil, ""`.
- **Struct Ops**: Loaded as a {{ godoc('StructOpsMap') }} from a
  `.struct_ops.link` section and attached via
  {{ godoc('link/AttachStructOps') }}.

## Common Attachment Patterns

See the [`link` package reference](https://pkg.go.dev/github.com/cilium/ebpf/link)
for the full list of supported hooks (XDP, TCX, Netkit, Netfilter, NetNs,
Cgroup, Kprobe/KprobeMulti, Uprobe/UprobeMulti, Tracepoint/RawTracepoint,
Tracing, LSM, Freplace, Iter and StructOps). A few hooks have library-specific
patterns worth calling out.

### Kprobes and Uprobes

{{ godoc('link/Kprobe') }} and {{ godoc('link/Kretprobe') }} automatically
retry with the running platform's syscall wrapper prefix (e.g. `__x64_`, see
{{ godoc('link/SyscallWrapper') }}), so passing `"sys_open"` works across
architectures.

For user space tracing, open the target binary with
{{ godoc('link/OpenExecutable') }} and attach using
{{ godoc('link/Executable.Uprobe') }}, `Uretprobe`, or their multi-probe
counterparts:

{{ go_example('DocAttachUprobe', title='Attach a uprobe to readline in /bin/bash') }}

{{ proj }} only inspects symbols defined in the opened ELF; it doesn't follow
dynamic linker imports. If a symbol lives in a shared library, open that `.so`
directly. To probe a raw file offset without symbol resolution, set
`UprobeOptions.Address` to the absolute file offset and pass `""` as the
symbol. `UprobeOptions.Offset` is always added relative to either the resolved
symbol or `Address`.

### Multi-Program Ordering (TCX and Netkit)

{{ linux_version("6.6", "TCX and Anchor-based program ordering were added in Linux 6.6; Netkit followed in 6.7.") }}

{{ godoc('link/AttachTCX') }} and {{ godoc('link/AttachNetkit') }} accept an
{{ godoc('link/Anchor') }} ({{ godoc('link/Head') }}, {{ godoc('link/Tail') }},
{{ godoc('link/BeforeLink') }}, {{ godoc('link/AfterLink') }}, etc.) to
control where a Program sits in the chain. Combine this with
{{ godoc('link/QueryPrograms') }} and `ExpectedRevision` to reject concurrent
modifications with `ESTALE`:

{{ go_example('DocTCXAnchor', title='Order TCX Programs with Anchor and ExpectedRevision') }}

!!! note "Classic TC"
    Package `link` doesn't manage classic TC qdiscs or `cls_bpf` filters. Use a
    Netlink library and pass {{ godoc('Program.FD') }} instead.

### Iterators

{{ godoc('link/AttachIter') }} takes {{ godoc('link/IterOptions') }} (with
optional `Map`, `Cgroup`, or `Task` filters) and returns an
{{ godoc('link/Iter') }}. Calling {{ godoc('link/Iter.Open') }} returns an
`io.ReadCloser` whose reads invoke the Program:

{{ go_example('DocAttachIter', title='Read output from a BPF iterator') }}

## Low-Level and Non-Link Attachments

- {{ godoc('link/AttachSocketFilter') }} attaches a `SocketFilter` Program to a
  `syscall.Conn` without creating a `Link`. Use
  {{ godoc('link/DetachSocketFilter') }} to detach while keeping the socket
  open.
- {{ godoc('link/AttachRawLink') }} wraps `BPF_LINK_CREATE` directly for hooks
  without a dedicated attach function, returning a {{ godoc('link/RawLink') }}.
- {{ godoc('link/RawAttachProgram') }} and {{ godoc('link/RawDetachProgram') }}
  wrap `BPF_PROG_ATTACH` and `BPF_PROG_DETACH` (for example, attaching `SkSKB`
  or `SkMsg` Programs to a `SockMap` or `SockHash`). These don't return a
  `Link`, so closing the Program won't detach it.
