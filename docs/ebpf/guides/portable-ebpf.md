# Shipping Portable eBPF-powered Applications

!!! tip ""
    We recommend building eBPF C code from within a container with a stable LLVM
    toolchain, as well as checking all generated `.o` and `.go` files into
    source control. This buys you fully-reproducible builds, prevents bugs due
    to team members using different LLVM versions and makes your packages fully
    independent and `go run`nable. It also prevents PII from leaking into ELFs
    in the form of absolute paths to `.c` source files in DWARF info.

## Cross-compiling

You may have noticed [bpf2go](../workflow/bpf2go.md) generating two sets of
files by default:

- `*_bpfel.o` and `*_bpfel.go` for little-endian architectures like amd64,
  arm64, riscv64 and loong64
- `*_bpfeb.o` and `*_bpfeb.go` for big-endian architectures like s390x, mips
  and ppc64

Both sets of `.go` files contain a `//go:embed` statement that slurps the
contents of the respective `.o` files into a byte slice at compile time. The
result is a standalone Go application binary that can be deployed to a target
machine without any of the `.o` files included. To further reduce runtime
dependencies, add `CGO_ENABLED=0` to `go build` and your application won't
depend on libc (assuming none of your other dependencies require cgo).

Because eBPF objects and Go scaffolding are generated for both big- and
little-endian architectures, cross-compiling your Go application is as simple
as setting `GOARCH` at compile time. For example, building for a Raspberry Pi
running 64-bit Linux:

```shell-session
CGO_ENABLED=0 GOARCH=arm64 go build
```

If your eBPF C code uses architecture-specific tracing macros like `PT_REGS_*`
or `BPF_KPROBE`, pass explicit targets to `bpf2go` (for example `-target
amd64,arm64`) instead of the generic `bpfel,bpfeb` default. See
[Targets and Cross-Compilation](../workflow/bpf2go.md#targets-and-cross-compilation)
for details.

## Compile Once - Run Everywhere (CO-RE)

Since we can generate a standalone binary and deploy it to any system, does that
mean tools built using {{ proj }} will magically work anywhere? Unfortunately,
no, not really.

The kernel's internal data structures change as the kernel progresses in
development, just like any other software. Differences in compile-time
configuration affect data structures and the presence of certain kernel symbols.
This means that, even when using the exact same kernel release, no two Linux
distributions will be the same when it comes to data layout.

This is problematic for authors that want to ship a single binary to their users
and expect it to work across multiple distributions and kernel versions. In
response to this, the term *Compile Once - Run Everywhere* (CO-RE) was coined to
describe the collection of techniques employed to achieve interoperability
across kernels. It relies on [BPF Type Format (BTF)](../concepts/btf.md) so field
offsets and type checks can be adjusted right before loading the Program into
the kernel. See [docs.ebpf.io](https://docs.ebpf.io/linux/concepts/core/) for
how to write CO-RE C code (`BPF_CORE_READ`, `bpf_core_field_exists`, etc.).

Alternatively, you may opt for shipping a full LLVM compiler toolchain along
with your application and recompiling the eBPF C against Linux kernel headers
present on the target machine. This approach is out of scope of the {{ proj }}
documentation.

### How {{ proj }} Applies CO-RE Relocations

When your ELF is compiled with `clang -g` (which `bpf2go` enforces), {{ proj }}
automatically resolves CO-RE relocations at load time against the running
kernel's BTF (`/sys/kernel/btf/vmlinux`) and any loaded kernel modules
(`/sys/kernel/btf/*`).

If a relocation can't be satisfied on the target kernel, {{ proj }} poisons the
instruction instead of aborting immediately. As long as that code path is
guarded (for example with `bpf_core_field_exists()` or a [Runtime
Constant](../concepts/global-variables.md#runtime-constants)), the verifier
eliminates it as dead code. If a poisoned instruction remains reachable, loading
fails with a `"bad CO-RE relocation"` error.

### External Kernel BTF

On kernels built without `CONFIG_DEBUG_INFO_BTF`, `/sys/kernel/btf/vmlinux`
won't exist. You can still run CO-RE Programs by loading an external BTF file
(for example from [BTFHub
Archive](https://github.com/aquasecurity/btfhub-archive)) and passing it via
{{ godoc('ProgramOptions.KernelTypes') }}:

{{ go_example('DocExternalKernelTypes', title='Provide external kernel BTF for CO-RE relocations') }}

If you also need CO-RE relocations against kernel module types that aren't
merged into `KernelTypes`, pass them in
{{ godoc('ProgramOptions.ExtraRelocationTargets') }}. When loading multiple
Programs or Collections against the running kernel's BTF, pass a shared
{{ godoc('btf/Cache') }} via {{ godoc('ProgramOptions.Cache') }} to avoid
re-parsing kernel BTF on every load.

## Kernel Configuration and Symbols

{{ proj }} also supports libbpf's virtual `.kconfig` and `.ksyms` sections at
load time:

- **`.kconfig`**: `LINUX_KERNEL_VERSION` (from the running kernel release) and
  `LINUX_HAS_SYSCALL_WRAPPER` (probed automatically) work out of the box.
  `CONFIG_*` variables are parsed from `/boot/config-<release>` or
  `/proc/config.gz`. Keep in mind that minimal hosts or containers often don't
  expose a kernel config file, in which case loading a Program that references
  `CONFIG_*` will fail.
- **`.ksyms`**: Untyped (`void`) kernel symbols are resolved from
  `/proc/kallsyms` (returning {{ godoc('ErrRestrictedKernel') }} if
  `kptr_restrict` blocks access and the symbol isn't `__weak`), and typed
  kernel global variables are resolved against `vmlinux` and module BTF.

## Adapting to Older Kernels

CO-RE handles changing struct layouts, but older kernels may also lack specific
map types, program types, helpers, or link mechanisms. {{ proj }} gives you a
few tools for bridging those gaps:

- **Probe and branch**: Use [Feature Detection](../concepts/features.md)
  (package `features`) at startup to check what the running kernel supports,
  and pass the result into your eBPF Program via [Runtime
  Constants](../concepts/global-variables.md#runtime-constants) (`volatile
  const`) so the verifier strips unsupported code paths.
- **Memory limits**: Call {{ godoc('rlimit/RemoveMemlock') }} on startup so
  loading doesn't fail on pre-5.11 kernels (see [Resource
  Limits](../concepts/rlimit.md)).
- **Automatic library fixups**: {{ proj }} automatically rewrites
  `bpf_probe_read_{kernel,user}(_str)` to `bpf_probe_read(_str)` on kernels
  before 5.5, retries kprobes with platform syscall prefixes (see
  {{ godoc('link/SyscallWrapper') }}), and falls back to legacy attachment APIs
  where available (see [Attaching Programs](../workflow/attaching.md)).

## Kfunc Availability

Kfuncs don't have the same UAPI stability guarantees as BPF helpers and may be
missing depending on kernel version, configuration, or loaded modules. Declare
optional kfuncs with `__ksym` and `__weak` and guard calls with
`bpf_ksym_exists()` (or a [Runtime
Constant](../concepts/global-variables.md#runtime-constants)) so the verifier
removes unreachable calls.

See [Kfuncs](../concepts/kfuncs.md) for how {{ proj }} resolves kfuncs across
`vmlinux` and kernel modules, checks signature compatibility, and handles
optional kfuncs.
