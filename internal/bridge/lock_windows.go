package bridge

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

func lockDirectory(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "instance.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")
	var overlap syscall.Overlapped
	const exclusiveAndImmediate = 3
	ok, _, callErr := proc.Call(f.Fd(), exclusiveAndImmediate, 0, 1, 0, uintptr(unsafe.Pointer(&overlap)))
	runtime.KeepAlive(&overlap)
	if ok == 0 {
		f.Close()
		return nil, fmt.Errorf("could not exclusively lock the data directory: %w", callErr)
	}
	return f, nil
}
