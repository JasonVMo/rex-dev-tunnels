//go:build !windows

package main

import (
	"net"
	"os"
)

func bridgePipe(client net.Conn, path string) {
	upstream, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer upstream.Close()
	pipeStreams(client, upstream)
}
