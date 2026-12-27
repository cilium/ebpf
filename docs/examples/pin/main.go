// pin_walk {
package main

import (
	"fmt"
	"log"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/pin"
)

func main() {
	for p, err := range pin.WalkDir("/sys/fs/bpf", nil) {
		if err != nil {
			log.Fatal(err)
		}

		switch obj := p.Object.(type) {
		case *ebpf.Map:
			info, err := obj.Info()
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("%s: map %q (%s)\n", p.Path, info.Name, info.Type)
		case *ebpf.Program:
			info, err := obj.Info()
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("%s: program %q (%s)\n", p.Path, info.Name, info.Type)
		case link.Link:
			info, err := obj.Info()
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("%s: link id=%d (type %d, program %d)\n", p.Path, info.ID, info.Type, info.Program)
		}
	}
}

// }
