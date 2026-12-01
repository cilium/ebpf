package sys

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/cilium/ebpf/internal/unix"
)

func init() {
	// Free up fd 0 for TestFD.
	stdin, err := unix.FcntlInt(os.Stdin.Fd(), unix.F_DUPFD_CLOEXEC, 1)
	if err != nil {
		panic(err)
	}

	old := os.Stdin
	os.Stdin = os.NewFile(uintptr(stdin), "stdin")
	old.Close()

	reserveFdZero()
}

func reserveFdZero() {
	fd, err := unix.Open(os.DevNull, syscall.O_RDONLY, 0)
	if err != nil {
		panic(err)
	}
	if fd != 0 {
		panic(errors.New("zero fd already taken"))
	}
}

func TestFD(t *testing.T) {
	_, err := NewFD(-1)
	qt.Assert(t, qt.IsNotNil(err), qt.Commentf("invalid fd should be rejected"))

	fd, err := NewFD(0)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Not(qt.Equals(fd.Int(), 0)), qt.Commentf("fd value should not be zero"))
	qt.Assert(t, qt.IsNil(fd.Close()))

	var stat unix.Stat_t
	err = unix.Fstat(0, &stat)
	qt.Assert(t, qt.ErrorIs(err, unix.EBADF), qt.Commentf("zero fd should be closed"))

	reserveFdZero()
}

func TestFDFile(t *testing.T) {
	fd := newFD(openFd(t))
	file, err := fd.File("test")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNotNil(file))

	qt.Assert(t, qt.IsNil(file.Close()))

	_, err = fd.File("closed")
	qt.Assert(t, qt.ErrorIs(err, ErrClosedFd))

	_, err = fd.Dup()
	qt.Assert(t, qt.ErrorIs(err, ErrClosedFd))
}

func TestFDDisownCleanup(t *testing.T) {
	budget := 10 * time.Second
	if testing.Short() {
		budget = 2 * time.Second
	}

	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	devNull := openFd(t)
	defer unix.Close(devNull)

	raws := make([]int, 4)
	for i := range raws {
		raw, err := unix.FcntlInt(uintptr(devNull), unix.F_DUPFD_CLOEXEC, 256)
		qt.Assert(t, qt.IsNil(err))
		raws[i] = raw
		defer unix.Close(raw)
	}

	isOpen := func(raw int) bool {
		var st unix.Stat_t
		return unix.Fstat(raw, &st) == nil
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for !stop.Load() {
			runtime.GC()
		}
	})

	deadline := time.Now().Add(budget)
	for _, raw := range raws {
		wg.Go(func() {
			for !stop.Load() && time.Now().Before(deadline) {
				for range 1000 {
					newFD(raw).Disown()
				}
				if !isOpen(raw) {
					break
				}
			}
			stop.Store(true)
		})
	}
	wg.Wait()

	runtime.GC()
	time.Sleep(10 * time.Millisecond)

	for _, raw := range raws {
		if !isOpen(raw) {
			t.Fatalf("fd %d was closed by the cleanup of a disowned FD", raw)
		}
	}
}

func openFd(tb testing.TB) int {
	fd, err := unix.Open(os.DevNull, syscall.O_RDONLY, 0)
	qt.Assert(tb, qt.IsNil(err))
	return fd
}
