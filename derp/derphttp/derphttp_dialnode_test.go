// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/tailcfg"
)

// dualStackTestNode is a relay node with both address families, so dialNode
// races the two legs. The addresses are documentation addresses: no dial is
// real, the stubbed dialer answers for both.
func dualStackTestNode() *tailcfg.DERPNode {
	return &tailcfg.DERPNode{
		Name:     "900a",
		RegionID: 900,
		HostName: "derp-sg" + tailcfg.DotInvalid,
		IPv4:     "192.0.2.10",
		IPv6:     "2001:db8::10",
		DERPPort: 443,
	}
}

// TestDialNodeErrorPreference is the second half of OM-669: the IPv6 leg fails
// instantly with ENETUNREACH, and must not become the only error anyone sees.
// The error dialNode returns — and so every DERP reconnect log line — names the
// family that actually needs explaining, and keeps the other one visible.
func TestDialNodeErrorPreference(t *testing.T) {
	refused := errors.New("connect: connection refused")
	timedOut := errors.New("i/o timeout")

	tests := []struct {
		name     string
		v4Err    error // returned after a short delay
		v6Err    error // returned immediately
		wantErr  error // errors.Is target
		wantText []string
	}{
		{
			name:     "IPv6 has no route, IPv4 is refused",
			v4Err:    refused,
			v6Err:    syscall.ENETUNREACH,
			wantErr:  refused,
			wantText: []string{"connection refused", "network is unreachable"},
		},
		{
			name:     "IPv6 has no route, IPv4 times out",
			v4Err:    timedOut,
			v6Err:    syscall.ENETUNREACH,
			wantErr:  timedOut,
			wantText: []string{"i/o timeout", "network is unreachable"},
		},
		{
			name:     "IPv4 has no route, IPv6 is refused",
			v4Err:    syscall.ENETUNREACH,
			v6Err:    refused,
			wantErr:  refused,
			wantText: []string{"connection refused"},
		},
		{
			name:     "both families have no route",
			v4Err:    syscall.ENETUNREACH,
			v6Err:    syscall.EHOSTUNREACH,
			wantErr:  syscall.EHOSTUNREACH,
			wantText: []string{"network is unreachable", "no route to host"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Client{
				logf: t.Logf,
				dialer: func(ctx context.Context, proto, addr string) (net.Conn, error) {
					if proto == "tcp6" {
						return nil, tt.v6Err
					}
					// The IPv4 leg lands second: the fast failure is the one
					// the old first-error rule would have returned.
					select {
					case <-time.After(20 * time.Millisecond):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					return nil, tt.v4Err
				},
			}
			_, err := c.dialNode(context.Background(), dualStackTestNode())
			if err == nil {
				t.Fatal("dialNode succeeded; want an error")
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("dialNode error = %v; want it to wrap %v", err, tt.wantErr)
			}
			for _, want := range tt.wantText {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("dialNode error %q does not mention %q; one family's failure still hides the other's", err, want)
				}
			}
		})
	}
}

// TestDialNodeBudgetKeepsFamilyErrors covers the other masking route: the fast
// family fails, the slow one is still dialing when dialNode's budget expires.
// The returned error then has to say both "we ran out of budget" and what the
// family that did answer said.
func TestDialNodeBudgetKeepsFamilyErrors(t *testing.T) {
	c := &Client{
		logf: t.Logf,
		dialer: func(ctx context.Context, proto, addr string) (net.Conn, error) {
			if proto == "tcp6" {
				return nil, &net.OpError{Op: "dial", Net: proto, Err: syscall.ENETUNREACH}
			}
			<-ctx.Done() // never answers within the budget
			return nil, ctx.Err()
		},
	}
	start := time.Now()
	_, err := c.dialNode(context.Background(), dualStackTestNode())
	if err == nil {
		t.Fatal("dialNode succeeded; want an error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("dialNode error = %v; want it to report the expired budget", err)
	}
	if !strings.Contains(err.Error(), "network is unreachable") {
		t.Errorf("dialNode error %q dropped the address family's error", err)
	}
	// The test must not be doing dialNodeTimeout's waiting for the wrong
	// reason: it should give up at the budget, not hang.
	if elapsed := time.Since(start); elapsed > dialNodeTimeout+2*time.Second {
		t.Errorf("dialNode took %v; want it bounded by dialNodeTimeout (%v)", elapsed, dialNodeTimeout)
	}
}
