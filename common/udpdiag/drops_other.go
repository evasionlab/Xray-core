//go:build !linux || (!amd64 && !arm64)

package udpdiag

import "syscall"

func socketDrops(syscall.RawConn) (uint32, bool) { return 0, false }
