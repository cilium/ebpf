# Pinning

Pinning associates a Map, Program or Link with a path on bpffs so it can outlive
the creating process or be shared across processes. See [Object
Lifecycle](object-lifecycle.md#pinning) for how pins interact with file
descriptors and garbage collection.

When you already know what kind of object lives at a pin path, use {{
godoc('LoadPinnedMap') }}, {{ godoc('LoadPinnedProgram') }} or {{
godoc('link/LoadPinnedLink') }}. When you don't know the type ahead of time, or
want to walk a bpffs directory tree, use package
[`pin`](https://pkg.go.dev/github.com/cilium/ebpf/pin).

All pinned-object loaders accept an optional {{ godoc('LoadPinOptions') }} (for
example `ReadOnly: true` or `WriteOnly: true`).

## Loading a Pin with {{ godoc('pin/Load', short=True) }}

{{ godoc('pin/Load') }} opens a single pinned object regardless of its type and
returns a {{ godoc('pin/Pinner') }} whose concrete type is one of `*ebpf.Map`,
`*ebpf.Program` or `link.Link`. Trying to open anything other than a BPF object
(such as a directory) returns an error.

Like the typed loaders, you own the returned object and are responsible for
calling `Close()` on it.

## Walking bpffs with {{ godoc('pin/WalkDir', short=True) }}

{{ godoc('pin/WalkDir') }} returns a Go iterator (`iter.Seq2[*pin.Pin, error]`)
that walks a directory tree rooted at `root` and yields a {{ godoc('pin/Pin') }}
for each pinned BPF object it finds (directories are skipped). On Linux, `root`
must be on a mounted bpffs; on Windows, `WalkDir` enumerates pinned objects
under the canonicalized path prefix.

Here's a minimal program that walks `/sys/fs/bpf` and prints each object's path,
name and type (Links don't have names in the kernel, so it prints their ID, type
and attached Program ID):

{{ go_example('pin_walk', title='Walk /sys/fs/bpf and print pinned objects') }}

### Taking Ownership of Yielded Objects

By default, `WalkDir` closes `p.Object` automatically when advancing to the next
iteration (or when exiting the loop early). To keep an object alive past the
loop body, call {{ godoc('pin/Pin.Take') }} and close the object yourself later:

{{ go_example('DocPinTake', title='Retain pinned Maps while walking bpffs') }}

!!! warning ""
    Save `p.Object` **before** calling `p.Take()`, since `Take()` sets
    `p.Object` to `nil` so `WalkDir` won't close it.

!!! note "Unpinning objects opened via package `pin`"
    Objects returned by `pin.Load` and `pin.WalkDir` don't track their pinned
    path internally, so calling `Unpin()` on them is a no-op. To remove a pin
    on Linux, call `os.Remove(p.Path)` (or open the object with
    `LoadPinnedMap`, `LoadPinnedProgram` or `link.LoadPinnedLink`).
