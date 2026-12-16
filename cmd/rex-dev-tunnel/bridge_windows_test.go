package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestLocalBridgeTCPToNamedPipe(t *testing.T) {
	createNamedPipe := kernel32.NewProc("CreateNamedPipeW")
	getClientPID := kernel32.NewProc("GetNamedPipeClientProcessId")
	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	impersonateClient := advapi32.NewProc("ImpersonateNamedPipeClient")
	revertToSelf := advapi32.NewProc("RevertToSelf")
	const (
		pipeAccessDuplex        = 0x3
		pipeRejectRemoteClients = 0x8
		fileFlagFirstInstance   = 0x00080000
	)
	for _, slash := range []bool{false, true} {
		name := "native"
		if slash {
			name = "slash"
		}
		t.Run(name, func(t *testing.T) {
			path := fmt.Sprintf(`\\.\pipe\rex-dev-tunnel-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
			pathPtr, err := syscall.UTF16PtrFromString(path)
			if err != nil {
				t.Fatal(err)
			}
			handle, _, err := createNamedPipe.Call(uintptr(unsafe.Pointer(pathPtr)),
				pipeAccessDuplex|fileFlagFirstInstance|syscall.FILE_FLAG_OVERLAPPED,
				pipeRejectRemoteClients, 1, 4096, 4096, 0, 0)
			if handle == uintptr(syscall.InvalidHandle) {
				t.Fatalf("CreateNamedPipeW: %v", err)
			}
			pipe := os.NewFile(handle, path)
			defer pipe.Close()

			if slash {
				path = strings.ReplaceAll(path, `\`, "/")
			}
			bridge := &LocalBridge{TargetTransport: "pipe", TargetAddr: path}
			if err := bridge.Start(); err != nil {
				t.Fatal(err)
			}
			defer bridge.Stop()
			client, err := net.DialTimeout("tcp", bridge.ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			deadline := time.Now().Add(2 * time.Second)
			for {
				var pid uint32
				ok, _, err := getClientPID.Call(handle, uintptr(unsafe.Pointer(&pid)))
				if ok != 0 && pid == uint32(os.Getpid()) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("bridge did not open the fixture pipe: pid=%d, error=%v", pid, err)
				}
				time.Sleep(5 * time.Millisecond)
			}
			// Like Rex, identify the pipe peer before any request bytes arrive.
			runtime.LockOSThread()
			if ok, _, err := impersonateClient.Call(handle); ok == 0 {
				runtime.UnlockOSThread()
				t.Fatalf("could not identify the pipe client before reading: %v", err)
			}
			if ok, _, err := revertToSelf.Call(); ok == 0 {
				t.Fatalf("RevertToSelf: %v", err)
			}
			runtime.UnlockOSThread()

			// Let the bridge start waiting for a pipe response before sending
			// the upgrade request. A synchronous client handle blocks the write.
			time.Sleep(50 * time.Millisecond)
			deadline = time.Now().Add(2 * time.Second)
			if err := pipe.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := client.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			const request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
			if _, err := io.WriteString(client, request); err != nil {
				t.Fatal(err)
			}
			pipeReader := bufio.NewReader(pipe)
			req, err := http.ReadRequest(pipeReader)
			if err != nil {
				t.Fatalf("opened pipe never received upgrade request: %v", err)
			}
			if req.Header.Get("Upgrade") != "websocket" {
				t.Fatalf("unexpected upgrade request: %v", req.Header)
			}
			const response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
			if _, err := io.WriteString(pipe, response); err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(client), req)
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
				t.Fatalf("unexpected upgrade response: %s %v", res.Status, res.Header)
			}

			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := pipeReader.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("pipe should close when TCP client disconnects: %v", err)
			}
		})
	}
}
