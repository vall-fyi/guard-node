package main

import (
	"encoding/binary"
	"syscall"
)

// fileCapNetRaw: the nmap binary carries CAP_NET_RAW as a permitted+effective file capability (setcap
// cap_net_raw,cap_net_admin+eip $(which nmap)), so it can open raw sockets with --privileged without root.
func fileCapNetRaw(path string) bool {
	buf := make([]byte, 64)
	n, err := syscall.Getxattr(path, "security.capability", buf)
	if err != nil || n < 12 {
		return false
	}
	magic := binary.LittleEndian.Uint32(buf[0:4])
	permitted := binary.LittleEndian.Uint32(buf[4:8])
	return magic&1 != 0 && permitted&(1<<13) != 0 // VFS_CAP_FLAGS_EFFECTIVE, CAP_NET_RAW
}
