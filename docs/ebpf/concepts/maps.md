# Maps

In {{ proj }}, BPF Maps are represented by {{ godoc('MapSpec') }} before loading
and {{ godoc('Map') }} once created in the kernel.

This page covers how to create, load and interact with Maps from Go. For an
overview of BPF map types and how to declare or use them in eBPF C, see
[docs.ebpf.io](https://docs.ebpf.io/linux/concepts/maps/) or `man 2 bpf`.

## Creating and Loading Maps

Most of the time, Maps are declared in eBPF C (see [Section
Naming](section-naming.md#map-sections)) and come out of an ELF via {{
godoc('CollectionSpec.Maps') }}. Before loading the CollectionSpec, you can
tweak fields on a `MapSpec` like `MaxEntries`, `Contents`, `Pinning` or
`InnerMap`. Once loaded into the kernel, changes to the `MapSpec` have no
effect.

After loading, grab the `Map` from {{ godoc('Collection.Maps') }} or let {{
godoc('CollectionSpec.LoadAndAssign') }} inject it into a struct (see [Loading
Objects](../workflow/loader.md)).

You can also create standalone Maps directly from Go without an ELF using {{
godoc('NewMap') }} or {{ godoc('NewMapWithOptions') }}:

{{ go_example('DocNewMap', title='Create a standalone Map from a MapSpec') }}

## Keys, Values and Marshaling

`Map` methods accept `any` for keys and values and encode or decode them in the
host's native byte order. A few types are supported:

- **Fixed-width Go types**: `uint32`, `uint64`, fixed-size arrays, and structs
  made of fixed-width fields. Untyped `int`/`uint` are rejected because their
  size is platform-dependent.
- **`[]byte`, `string`, `unsafe.Pointer`**: useful when you already have raw
  bytes or want to avoid allocations on hot paths.
- **Custom marshalers**: types implementing `encoding.BinaryMarshaler` and
  `encoding.BinaryUnmarshaler` (see the `Example_customMarshaler` example in
  the Go reference).
- **Map and Program handles**: for `ArrayOfMaps`, `HashOfMaps` and
  `ProgramArray`, pass `*ebpf.Map` or `*ebpf.Program` on writes, and
  `**ebpf.Map` or `**ebpf.Program` on lookups.

The marshaled length must match the Map's `KeySize` or `ValueSize` exactly.

!!! warning "Struct padding"
    When a Go struct contains padding or unexported fields, {{ proj }} falls
    back to `encoding/binary`, which **ignores Go struct padding**. C structs
    usually include alignment padding by default, so a hand-written Go struct
    can end up shorter than the kernel expects.

    If you use bpf2go, it generates matching Go structs for your map keys and
    values from BTF automatically. When writing structs by hand, add explicit
    `_ [N]byte` padding fields so the layout matches C byte for byte.

!!! note ""
    `MapSpec.Key` and `MapSpec.Value` hold BTF types, which {{ proj }} uploads
    to the kernel on map creation (for `bpftool` pretty-printing, spinlocks,
    etc.) and bpf2go uses for code generation. They are **not** used at runtime
    to marshal Go values.

## Reading, Writing and Deleting

- {{ godoc('Map.Put') }} creates or overwrites an entry (shorthand for calling
  {{ godoc('Map.Update') }} with {{ godoc('UpdateAny') }}).
- {{ godoc('Map.Update') }} accepts explicit flags: {{ godoc('UpdateNoExist')
  }}, {{ godoc('UpdateExist') }} and {{ godoc('UpdateLock') }}.
- {{ godoc('Map.Lookup') }} decodes a value into a pointer.
    - {{ godoc('Map.LookupWithFlags') }} for {{ godoc('LookupLock') }}
      (spin-locked maps)
    - {{ godoc('Map.LookupBytes') }} if you just want a `[]byte` (returns
      `nil, nil` when missing)
    - {{ godoc('Map.LookupAndDelete') }} for atomic pop/delete (also used with
      `nil` keys on Queue/Stack maps).
- {{ godoc('Map.Delete') }} removes an entry.

When a key isn't present, `Lookup`, `LookupAndDelete` and `Delete` return an
error wrapping {{ godoc('ErrKeyNotExist') }}.

{{ go_example('DocMapCRUD', title='Put, Update, Lookup and Delete entries') }}

## Iterating

{{ godoc('Map.Iterate') }} returns a {{ godoc('MapIterator') }} to walk all
entries in a Map:

{{ go_example('DocMapIterate', title='Iterate over all entries in a Map') }}

Be aware that kernel map iteration isn't a snapshot. Deleting keys concurrently
from a hash map can cause keys to be visited more than once, or cause iteration
to abort with an error wrapping {{ godoc('ErrIterationAborted') }}.

## Batch Operations

{{ linux_version("5.6", "BPF_MAP_*_BATCH commands were added in Linux 5.6.") }}

{{ godoc('Map.BatchLookup') }}, {{ godoc('Map.BatchLookupAndDelete') }}, {{
godoc('Map.BatchUpdate') }} and {{ godoc('Map.BatchDelete') }} operate on
multiple entries per syscall. All of them expect Go **slices** for keys and
values (not pointers to slices).

`BatchLookup` and `BatchLookupAndDelete` take a {{ godoc('MapBatchCursor') }} to
track progress across calls. When the end of the Map is reached, they return an
error wrapping {{ godoc('ErrKeyNotExist') }}, even if `n > 0` entries were
written on that final call:

{{ go_example('DocMapBatchLookup', title='Read a Map in batches using MapBatchCursor') }}

A couple of caveats to keep in mind:

- On kernels that don't support batch operations (or for map types without batch
  support, such as per-CPU arrays before 5.13), batch calls return an error
  wrapping {{ godoc('ErrNotSupported') }}.
- For hash maps, the kernel returns `ENOSPC` if your batch slice is smaller than
  a single hash bucket.

## Per-CPU Maps

For per-CPU map types (`PerCPUHash`, `PerCPUArray`, `LRUCPUHash`), values are
slices with one element per possible CPU (see {{ godoc('PossibleCPU') }} and {{
godoc('MustPossibleCPU') }}):

- On `Lookup` and `LookupAndDelete`, pass either a pre-allocated slice of length
  `PossibleCPU()`. A pointer to a slice (`&values`) will cause a slice to be
  allocated for you.
- On `Put` and `Update`, pass a slice of length `<= PossibleCPU()`. Shorter
  slices are zero-padded for the remaining CPUs.

{{ go_example('DocMapPerCPU', title='Read and sum per-CPU values') }}

For batch operations on per-CPU maps, pass a flat slice of length
`len(keys) * PossibleCPU()`.

## Pinning and Replacing

To automatically pin a Map on creation (or reuse an existing pin if {{
godoc('MapSpec.Compatible') }} succeeds), set {{ godoc('MapSpec.Pinning') }} to
{{ godoc('PinByName') }} and provide an existing bpffs directory via {{
godoc('MapOptions.PinPath') }}. The file name of the pin will be the value of {{
godoc('MapSpec.Name') }}.

{{ go_example('DocMapPinByName', title='Automatically pin or reuse a Map by name') }}

If an existing pinned Map at that path doesn't match the `MapSpec`, loading
fails with an error wrapping {{ godoc('ErrMapIncompatible') }}.

For manual pinning, use {{ godoc('Map.Pin') }}, {{ godoc('Map.Unpin') }} and {{
godoc('LoadPinnedMap') }}. Calling `Pin` on an already-pinned `Map` moves the
pin on the same filesystem; use {{ godoc('Map.Clone') }} first if you need a
second pin at a different path.

If you already hold an open `*ebpf.Map` and want a newly loaded Collection to
use it instead of creating a fresh one, pass it via {{
godoc('CollectionOptions.MapReplacements') }}.

See [Object Lifecycle](object-lifecycle.md) for how `Close()`, garbage
collection, bpffs pins and `ProgramArray` lifetimes interact.

## Memory-Mapped Maps

{{ linux_version("5.5", "BPF_F_MMAPABLE was added in Linux 5.5.") }}

For Array and Arena maps created with `BPF_F_MMAPABLE`, {{ godoc('Map.Memory')
}} exposes a {{ godoc('Memory') }} handle backed by `mmap`, letting you read and
write map contents without syscalls. You can also call {{ godoc('Map.Freeze') }}
to prevent any further writes to a Map from user space.
