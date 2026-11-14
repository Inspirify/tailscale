// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package neterror

import (
	"errors"

	"golang.org/x/sys/windows"
)

func init() {
	packetWasTruncated = func(err error) bool {
		return errors.Is(err, windows.WSAEMSGSIZE)
	}
	// Winsock's versions of ENETUNREACH/EHOSTUNREACH ("the network/host is
	// unreachable") are what a send on a routeless family returns on Windows.
	routeUnreachableErrs = append(routeUnreachableErrs,
		windows.WSAENETUNREACH,
		windows.WSAEHOSTUNREACH,
	)
}
