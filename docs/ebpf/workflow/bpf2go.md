# Building with bpf2go

`bpf2go` is a code generator shipped with {{ proj }}. It compiles an eBPF C
source file with `clang`, embeds the resulting ELF into your Go package via
`//go:embed`, and generates typed Go structs and loaders so you don't have to
look up Maps, Programs and Variables by string.

For a step-by-step walkthrough of setting up `bpf2go` in a new project, see
[Getting Started](../guides/getting-started.md#compile-ebpf-c-and-generate-scaffolding-using-bpf2go).

## Installation and Invocation

Add `bpf2go` as a Go tool dependency so its version always stays in sync with
the library:

```shell-session
go get -tool github.com/cilium/ebpf/cmd/bpf2go
```

Invoke it from a `//go:generate` directive in your package:

```go
//go:generate go tool bpf2go [options] <ident> <source.c> [-- <cflags>]
```

`<ident>` is the stem used for all generated Go types, functions and constants.
Its capitalization controls Go visibility: `Counter` generates exported symbols
(`LoadCounter`, `CounterObjects`), while `counter` keeps them unexported
(`loadCounter`, `counterObjects`). Generated filenames default to lowercase
`<ident>` (override with `-output-stem`).

By default, `bpf2go` compiles with `clang -O2 -mcpu=v1 -g` (plus reproducible
debug path flags) and strips DWARF debug sections with `llvm-strip -g` while
keeping BTF intact. You can pass extra compiler flags (or override `-O2` and
`-mcpu=v1`) after `--`, via `-cflags`, or through `$BPF2GO_CFLAGS`. Flags after
`--` take precedence over `-cflags` and `$BPF2GO_CFLAGS`. Pass `-no-strip` to
keep DWARF info.

## Generated Code

For a stem `foo`, `bpf2go` emits `<stem>_<target>.o` and `<stem>_<target>.go`
for each target. The Go file embeds the `.o` file and provides:

- **`loadFoo()`**: parses the embedded ELF into a {{ godoc('CollectionSpec') }}.
- **`loadFooObjects(obj, opts)`**: shorthand for `loadFoo()` followed by
  {{ godoc('CollectionSpec.LoadAndAssign') }}.
- **`fooObjects`**: embeds `fooPrograms`, `fooMaps` and `fooVariables`, with a
  `Close()` method covering all Programs and Maps. You can also pass
  `fooPrograms` or `fooMaps` on their own to `loadFooObjects` / `LoadAndAssign`
  for selective loading.
- **`fooSpecs`**: embeds `fooProgramSpecs`, `fooMapSpecs` and
  `fooVariableSpecs`. Pass it to {{ godoc('CollectionSpec.Assign') }} when you
  want typed access to specs (for example to modify `MaxEntries` or set a
  `VariableSpec`) before loading.
- **Name constants**: `fooMap*`, `fooProg*` and `fooVar*` holding the raw ELF
  object names for safe lookups in `Collection` or `CollectionSpec`.

!!! tip "Test-only BPF programs"
    When `//go:generate` lives in a `*_test.go` file, `bpf2go` automatically
    appends `_test` to the generated filenames (override with
    `-output-suffix`), keeping test BPF code out of production builds.

## Generated Go Types

By default, `bpf2go` emits Go type declarations for structs, unions and enums
used as Map keys, Map values, or global variables in the ELF. Generated structs
embed `structs.HostLayout` and include explicit padding fields so their memory
layout matches C byte for byte.

- Pass `-type <name>` (repeatable) to generate Go declarations for additional C
  types that aren't referenced by a Map or global variable, such as ring buffer
  or perf event payloads.
- Pass `-no-global-types` to disable automatic generation of Map and variable
  types.

## Targets and Cross-Compilation

By default, `-target` is `bpfel,bpfeb`, which compiles generic little-endian
and big-endian BPF objects and tags each generated Go file with the matching
Linux `GOARCH` build constraints.

If your eBPF C code uses architecture-specific macros (such as `PT_REGS_*` or
`BPF_KPROBE` from `<bpf/bpf_tracing.h>`), generic `bpfel`/`bpfeb` won't
compile because `__TARGET_ARCH_<arch>` isn't defined. Pass explicit Go
architectures instead:

```go
//go:generate go tool bpf2go -target amd64,arm64 counter counter.c
```

This defines `-D__TARGET_ARCH_x86` and `-D__TARGET_ARCH_arm64` and emits
`counter_x86_bpfel.{o,go}` and `counter_arm64_bpfel.{o,go}` with per-arch build
constraints. You can also use `-target native` to compile only for the host
architecture.

Use `-tags` to attach extra Go build constraints to generated files (for
example, `-tags linux`).

## Build System Integration

Several flags have environment variable equivalents so you can configure every
`bpf2go` invocation across a repository in one place:

| Flag | Environment variable | Purpose |
| :--- | :--- | :--- |
| `-cc` | `BPF2GO_CC` | Compiler binary (supports multi-word values like `ccache clang`) |
| `-cflags` | `BPF2GO_CFLAGS` | Default compiler flags (supports quoted arguments) |
| `-strip` | `BPF2GO_STRIP` | Strip binary (defaults to `llvm-strip`, matching any `clang-<ver>` suffix) |
| `-makebase` | `BPF2GO_MAKEBASE` | Emit Make-compatible `.go.d` header dependency files relative to a directory |
| `-verbose` | `V` | Enable verbose logging (`V=1`) |

When invoking `bpf2go` outside of `go generate`, use `-go-package` (otherwise
read from `$GOPACKAGE`) and `-output-dir` to control where files are written.
Run `go tool bpf2go -h` for the full list of options and targets.
