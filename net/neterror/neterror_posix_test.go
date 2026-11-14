// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9 && !js && !wasip1 && !wasm

package neterror

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestIsRouteUnreachable(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"other", errors.New("foo"), false},
		{"enetunreach", syscall.ENETUNREACH, true},
		{"ehostunreach", syscall.EHOSTUNREACH, true},
		// The same errors as the kernel actually delivers them: wrapped in
		// net.OpError/os.SyscallError by the net package.
		{
			name: "wrapped enetunreach",
			err: &net.OpError{
				Op:  "write",
				Net: "udp",
				Err: &os.SyscallError{Syscall: "sendto", Err: syscall.ENETUNREACH},
			},
			want: true,
		},
		{
			name: "wrapped with %w",
			err:  fmt.Errorf("send: %w", syscall.EHOSTUNREACH),
			want: true,
		},
		// Not route errors: a lost packet, a closed socket, a timeout, a
		// firewall block. Treating any of these as "no route" would hide a
		// path problem behind an address-family verdict.
		{"econnrefused", syscall.ECONNREFUSED, false},
		{"eperm", syscall.EPERM, false},
		{"eagain", syscall.EAGAIN, false},
		{"econnreset", syscall.ECONNRESET, false},
		{"closed", net.ErrClosed, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsRouteUnreachable(tt.err); got != tt.want {
				t.Errorf("IsRouteUnreachable(%v) = %v; want %v", tt.err, got, tt.want)
			}
		})
	}
}
