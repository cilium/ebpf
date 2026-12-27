package examples

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/pin"
)

func DocPinTake() {
	var maps []*ebpf.Map
	defer func() {
		for _, m := range maps {
			m.Close()
		}
	}()

	for p, err := range pin.WalkDir("/sys/fs/bpf/my_app", nil) {
		if err != nil {
			panic(err)
		}

		if m, ok := p.Object.(*ebpf.Map); ok {
			// Grab p.Object before calling Take(), since Take() clears it.
			p.Take()
			maps = append(maps, m)
		}
	}

	fmt.Printf("opened %d maps\n", len(maps))
}
