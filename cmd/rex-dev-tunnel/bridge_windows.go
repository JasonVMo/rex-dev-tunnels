package main

import (
	"io"
	"net"
	"os"
	"strings"
	"syscall"
)

func bridgePipe(client net.Conn, path string) {
	const (
		securitySQOSPresent    = 0x00100000
		securityIdentification = 0x00010000
	)
	name, err := syscall.UTF16PtrFromString(strings.ReplaceAll(path, "/", `\`))
	if err != nil {
		return
	}
	// Overlapped I/O allows simultaneous reads and writes. Static identification
	// lets Rex identify its pipe peer before reading without granting impersonation rights.
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_OVERLAPPED|securitySQOSPresent|securityIdentification, 0)
	if err != nil {
		return
	}
	upstream := os.NewFile(uintptr(h), path)

	// Named pipes in byte mode cannot half-close. Close the pipe to cancel
	// pending I/O when either peer disconnects.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, client)
		_ = upstream.Close()
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
	<-done
}
