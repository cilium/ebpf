//go:build linux

package examples

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

func DocExternalKernelTypes(spec *ebpf.CollectionSpec) {
	// Load an external BTF file (for example from BTFHub) on kernels built
	// without CONFIG_DEBUG_INFO_BTF.
	kernelBTF, err := btf.LoadSpec("5.4.0-100-generic.btf")
	if err != nil {
		panic(err)
	}

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			KernelTypes: kernelBTF,
		},
	})
	if err != nil {
		panic(err)
	}
	defer coll.Close()
}
