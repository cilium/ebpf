package btf

import (
	"os"
	"runtime"
	"sync"
	"testing"

	"github.com/cilium/ebpf/internal/testutils"

	"github.com/go-quicktest/qt"
)

func TestLoadKernelSpec(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); os.IsNotExist(err) {
		t.Skip("/sys/kernel/btf/vmlinux not present")
	}

	spec, err := LoadKernelSpec()
	if err != nil {
		t.Fatal("Can't load kernel spec:", err)
	}

	if !testutils.IsVersionLessThan(t, "linux:6.16") {
		maps, err := os.ReadFile("/proc/self/maps")
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.StringContains(string(maps), " /sys/kernel/btf/vmlinux\n"))
	}

	// Prevent finalizer from unmapping vmlinux.
	runtime.KeepAlive(spec)
}

func TestLoadKernelModuleSpec(t *testing.T) {
	testutils.RequireTestmod(t, "module BTF")

	_, err := LoadKernelModuleSpec("bpf_testmod")
	qt.Assert(t, qt.IsNil(err))
}

func TestCache(t *testing.T) {
	c := NewCache()

	qt.Assert(t, qt.IsNil(c.kernelTypes))
	qt.Assert(t, qt.HasLen(c.moduleTypes, 0))
	qt.Assert(t, qt.IsNil(c.loadedModules))

	// Test that Kernel() creates only one copy per Cache instance.
	spec1, err := c.Kernel()
	testutils.SkipIfNotSupported(t, err)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(spec1))

	spec2, err := c.Kernel()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(spec2))

	qt.Assert(t, qt.Equals(spec1, spec2))

	// Test that Module() creates only one copy per Cache instance.
	mod1, err := c.Module("bpf_testmod")
	if !os.IsNotExist(err) {
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNotNil(mod1))

		mod2, err := c.Module("bpf_testmod")
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNotNil(mod2))

		qt.Assert(t, qt.Equals(mod1, mod2))
	}

	// Test that Modules only reads modules once.
	_, err = c.Modules()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(c.loadedModules))
}

func TestCacheConcurrentKernel(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); os.IsNotExist(err) {
		t.Skip("/sys/kernel/btf/vmlinux not present")
	}

	const goroutines = 8

	c := NewCache()
	specs := make([]*Spec, goroutines)
	errs := make([]error, goroutines)

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := range goroutines {
		go func(i int) {
			defer wg.Done()
			specs[i], errs[i] = c.Kernel()
		}(i)
	}
	wg.Wait()

	for _, err := range errs {
		qt.Assert(t, qt.IsNil(err))
	}
	for i := 1; i < goroutines; i++ {
		qt.Assert(t, qt.Equals(specs[0], specs[i]))
	}
}

func TestCacheConcurrentModule(t *testing.T) {
	testutils.RequireTestmod(t, "module BTF")

	const goroutines = 8

	c := NewCache()
	specs := make([]*Spec, goroutines)
	errs := make([]error, goroutines)

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := range goroutines {
		go func(i int) {
			defer wg.Done()
			specs[i], errs[i] = c.Module("bpf_testmod")
		}(i)
	}
	wg.Wait()

	for _, err := range errs {
		qt.Assert(t, qt.IsNil(err))
	}
	for i := 1; i < goroutines; i++ {
		qt.Assert(t, qt.Equals(specs[0], specs[i]))
	}
}

func TestLoadKernelInlineSpec(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); os.IsNotExist(err) {
		t.Skip("/sys/kernel/btf/vmlinux not present")
	}

	if _, err := os.Stat("/sys/kernel/btf/vmlinux.inline"); os.IsNotExist(err) {
		t.Skip("/sys/kernel/btf/vmlinux.inline not present")
	}

	inline, err := LoadKernelInlineSpec()
	qt.Assert(t, qt.IsNil(err))

	var locsec *LocSec
	err = inline.TypeByName("inline.text", &locsec)
	qt.Assert(t, qt.IsNil(err))
}

func TestLoadKernelModuleInlineSpec(t *testing.T) {
	testutils.RequireTestmod(t, "module BTF and inline BTF")
	if _, err := os.Stat("/sys/kernel/btf/bpf_testmod.inline"); os.IsNotExist(err) {
		t.Skip("/sys/kernel/btf/bpf_testmod.inline not present")
	}

	inline, err := LoadKernelModuleInlineSpec("bpf_testmod")
	qt.Assert(t, qt.IsNil(err))

	var locsec *LocSec
	err = inline.TypeByName("inline.text", &locsec)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(len(locsec.Locs) > 0))

	loc := locsec.Locs[0]
	_, ok := loc.Func.(*Func)
	qt.Assert(t, qt.IsTrue(ok))

	locProto, ok := loc.LocProto.(*LocProto)
	qt.Assert(t, qt.IsTrue(ok))
	qt.Assert(t, qt.IsTrue(len(locProto.Params) > 0))

	_, ok = locProto.Params[0].(*LocParam)
	qt.Assert(t, qt.IsTrue(ok))
}

func TestCacheInline(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux.inline"); os.IsNotExist(err) {
		t.Skip("/sys/kernel/btf/vmlinux.inline not present")
	}

	if _, err := os.Stat("/sys/kernel/btf/bpf_testmod.inline"); os.IsNotExist(err) {
		t.Skip("/sys/kernel/btf/bpf_testmod.inline not present")
	}

	c := NewCache()

	qt.Assert(t, qt.IsNil(c.kernelInlineTypes))
	qt.Assert(t, qt.HasLen(c.moduleInlineTypes, 0))
	qt.Assert(t, qt.IsNil(c.loadedModules))

	// Test that KernelInline() creates only one copy per Cache instance.
	spec1, err := c.KernelInline()
	testutils.SkipIfNotSupported(t, err)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(spec1))

	spec2, err := c.KernelInline()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(spec2))

	qt.Assert(t, qt.Equals(spec1, spec2))

	// Test that ModuleInline() creates only one copy per Cache instance.
	mod1, err := c.ModuleInline("bpf_testmod")
	if !os.IsNotExist(err) {
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNotNil(mod1))

		mod2, err := c.ModuleInline("bpf_testmod")
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNotNil(mod2))

		qt.Assert(t, qt.Equals(mod1, mod2))
	}

	// Test that Modules only reads modules once.
	_, err = c.Modules()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(c.loadedModules))
}
