# Kfuncs

{{ linux_version("5.13", "BPF kfuncs were introduced in Linux 5.13.") }}

Kfuncs are kernel functions callable from eBPF Programs. Unlike BPF helpers,
they aren't part of the stable UAPI, can be provided by kernel modules, and are
resolved via BTF rather than fixed integer IDs.

{{ proj }} resolves kfunc calls automatically while loading a Program; there is
no extra Go API to invoke. For how kfuncs work in the kernel and how to declare
them in C, see [docs.ebpf.io](https://docs.ebpf.io/linux/concepts/kfuncs).

## Resolution and Kernel Modules

When an ELF references kfuncs (emitted by `clang` into the virtual `.ksyms` BTF
section), {{ proj }} resolves each one at load time:

1. It looks up the function in the running kernel's `vmlinux` BTF.
2. If not found there, it scans loaded kernel modules' BTFs
   (`/sys/kernel/btf/*`), opens a handle to the matching module's BTF, and
   passes it to `BPF_PROG_LOAD` via `fd_array` automatically.

If a required kfunc can't be found (or the running kernel doesn't expose BTF),
loading fails with an error wrapping {{ godoc('ErrNotSupported') }}.

A few things to keep in mind:

- **Share a BTF cache**: If you load multiple Programs or Collections that call
  kfuncs, pass a shared {{ godoc('btf/Cache') }} via
  {{ godoc('ProgramOptions.Cache') }} so `vmlinux` and module BTF aren't parsed
  repeatedly.
- **Live kernel BTF only**: {{ godoc('ProgramOptions.KernelTypes') }} only
  applies to CO-RE relocations, not kfuncs. Kfunc BTF IDs and module file
  descriptors must come from the running kernel.
- **Module permissions**: Looking up kfuncs in kernel modules requires
  `CAP_SYS_ADMIN` to open module BTF handles. Without it, module kfuncs behave
  as not found.

## Signature Compatibility

Before handing the Program to the verifier, {{ proj }} checks that the C
prototype declared in your ELF is compatible with the kernel's BTF using
{{ godoc('btf/CheckTypeCompatibility') }} (matching argument count and
compatible argument and return types). If a kfunc's signature changed between
kernel versions, loading fails early with a descriptive mismatch error.

## Optional Kfuncs

Because kfuncs don't have UAPI stability guarantees, a kfunc may be missing on
older kernels, under a different kernel configuration, or when its kernel
module isn't loaded. To make a kfunc optional, declare it with both `__ksym`
and `__weak`, and guard every call with
[`bpf_ksym_exists()`](https://docs.ebpf.io/ebpf-library/libbpf/ebpf/bpf_ksym_exists):

{{ c_example('kfuncs_optional', title='Guard optional kfunc calls') }}

If a weak kfunc isn't present on the running kernel, {{ proj }} sets its
address to zero (so `bpf_ksym_exists()` returns false) and poisons direct calls
to it. The verifier then eliminates the guarded branch as dead code. An
unguarded call to a missing weak kfunc stays reachable and fails loading with
an `"unknown kfunc"` error.

For cases where user space needs to decide which path to take (for instance
when choosing between two different kfunc signatures), you can also gate calls
with [Runtime Constants](global-variables.md#runtime-constants).
