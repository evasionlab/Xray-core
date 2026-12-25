//go:build linux && (amd64 || arm64)

package udpdiag

import (
	"golang.org/x/sys/unix"
	"syscall"
	"unsafe"
)

func socketDrops(raw syscall.RawConn) (uint32, bool) {
	var info [unix.SK_MEMINFO_DROPS + 1]uint32
	size := uint32(unsafe.Sizeof(info))
	var errno syscall.Errno
	err := raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO, uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&size)), 0)
	})
	return info[unix.SK_MEMINFO_DROPS], err == nil && errno == 0 && size == uint32(unsafe.Sizeof(info))
}
