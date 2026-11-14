// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netcheck

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
)

// familySender is a stubbed SendPacket for the address-family reports below. A
// family marked reachable answers every STUN request on the spot (netcheck's
// contract allows a reply to arrive before SendPacket returns); a family marked
// unreachable fails every send with ENETUNREACH, which is what a kernel with an
// address family's stack but no route for it does. Nothing here needs a real
// socket, let alone a netns, so the family's reachability is the only variable.
type familySender struct {
	t         *testing.T
	reachable [numFamilies]bool
	replyFrom [numFamilies]netip.AddrPort

	mu   sync.Mutex
	sent [numFamilies]int
}

func newFamilySender(t *testing.T, v4, v6 bool) *familySender {
	return &familySender{
		t:         t,
		reachable: [numFamilies]bool{familyV4: v4, familyV6: v6},
		replyFrom: [numFamilies]netip.AddrPort{
			familyV4: netip.MustParseAddrPort("127.0.0.1:3478"),
			familyV6: netip.MustParseAddrPort("[2001:db8::1]:3478"),
		},
	}
}

// install makes c send through s.
func (s *familySender) install(c *Client) {
	c.SendPacket = func(pkt []byte, dst netip.AddrPort) (int, error) {
		fam := familyV4
		if dst.Addr().Is6() {
			fam = familyV6
		}
		s.mu.Lock()
		s.sent[fam]++
		s.mu.Unlock()
		if !s.reachable[fam] {
			return 0, syscall.ENETUNREACH
		}
		tx, err := stun.ParseBindingRequest(pkt)
		if err != nil {
			s.t.Errorf("SendPacket: bad binding request: %v", err)
			return 0, err
		}
		src := s.replyFrom[fam]
		c.ReceiveSTUNPacket(stun.Response(tx, src), src)
		return len(pkt), nil
	}
}

func (s *familySender) sentTo(fam addrFamily) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent[fam]
}

// dualStackTestDERPMap is one region whose single node carries both address
// families, so a probe plan includes both no matter what the test host's own
// interfaces look like (tailcfg's IsTestNode is true for a 127.0.0.1 node).
func dualStackTestDERPMap() *tailcfg.DERPMap {
	return &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			900: {
				RegionID:   900,
				RegionCode: "oaken-sg",
				Nodes: []*tailcfg.DERPNode{{
					Name:     "900a",
					RegionID: 900,
					HostName: "derp-sg" + tailcfg.DotInvalid,
					IPv4:     "127.0.0.1",
					IPv6:     "2001:db8::1",
					STUNPort: 3478,
					STUNOnly: true,
				}},
			},
		},
	}
}

// logCollector records log lines so a test can assert what an operator would
// have read.
type logCollector struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCollector) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logCollector) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

// TestReportOneFamilyHasNoRoute is the OM-669 report: a host with an IPv6
// stack but no IPv6 route, offered a DERP map that advertises IPv6, still
// reports the path it has. The unreachable family is unavailable, not failed:
// it does not clear the other family's UDP, IPv4 or DERP result, and it does
// not hold the report open for the whole STUN budget.
func TestReportOneFamilyHasNoRoute(t *testing.T) {
	tests := []struct {
		name                     string
		v4Reachable              bool
		v6Reachable              bool
		wantUDP, wantIPv4, want6 bool
	}{
		{"IPv4 works, IPv6 has no route", true, false, true, true, false},
		{"both families work", true, true, true, true, true},
		{"IPv6 works, IPv4 has no route", false, true, true, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestClient(t)
			c.SkipExternalNetwork = true
			var logs logCollector
			c.Logf = logs.logf
			sender := newFamilySender(t, tt.v4Reachable, tt.v6Reachable)
			sender.install(c)

			start := time.Now()
			r, err := c.GetReport(context.Background(), dualStackTestDERPMap(), nil)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}

			if r.UDP != tt.wantUDP {
				t.Errorf("UDP = %v; want %v", r.UDP, tt.wantUDP)
			}
			if r.IPv4 != tt.wantIPv4 {
				t.Errorf("IPv4 = %v; want %v", r.IPv4, tt.wantIPv4)
			}
			if r.IPv6 != tt.want6 {
				t.Errorf("IPv6 = %v; want %v", r.IPv6, tt.want6)
			}
			if r.PreferredDERP != 900 {
				t.Errorf("PreferredDERP = %v; want 900 (the working family's latency)", r.PreferredDERP)
			}

			// A family that cannot route used to leave its probe set open until
			// stunProbeTimeout expired, which made a healthy path read as a
			// blocked one and delayed every report by three seconds.
			if elapsed >= stunProbeTimeout {
				t.Errorf("report took %v; a family with no route must not hold it open to stunProbeTimeout (%v)", elapsed, stunProbeTimeout)
			}

			var unavailable string
			switch {
			case tt.v4Reachable && !tt.v6Reachable:
				unavailable = "IPv6"
			case tt.v6Reachable && !tt.v4Reachable:
				unavailable = "IPv4"
			}
			if unavailable == "" {
				if logs.contains("is unavailable") {
					t.Errorf("both families are reachable, but netcheck logged one as unavailable")
				}
				return
			}
			if !logs.contains(unavailable + " is unavailable") {
				t.Errorf("no log line names %s as unavailable; a reader cannot tell no-route from a blocked path", unavailable)
			}
		})
	}
}

// TestIncrementalReportSkipsUnroutableFamily checks the finding is carried into
// the next probe plan: an incremental report must not spend probes on a family
// the previous report found no route for. The verdict is dropped again by a
// full report, which re-tests the family.
func TestIncrementalReportSkipsUnroutableFamily(t *testing.T) {
	c := newTestClient(t)
	c.SkipExternalNetwork = true
	sender := newFamilySender(t, true, false)
	sender.install(c)
	dm := dualStackTestDERPMap()

	if _, err := c.GetReport(context.Background(), dm, nil); err != nil {
		t.Fatal(err)
	}
	firstV6 := sender.sentTo(familyV6)
	if firstV6 == 0 {
		t.Fatalf("the first (full) report sent no IPv6 probe, so there is nothing to skip")
	}

	if _, err := c.GetReport(context.Background(), dm, nil); err != nil {
		t.Fatal(err)
	}
	if got := sender.sentTo(familyV6); got != firstV6 {
		t.Errorf("the incremental report sent %d more IPv6 probes (%d -> %d); a family with no route must not be planned again", got-firstV6, firstV6, got)
	}

	// A full report is where a family gets another chance: an interface change
	// is not the only way a route can appear.
	c.MakeNextReportFull()
	if _, err := c.GetReport(context.Background(), dm, nil); err != nil {
		t.Fatal(err)
	}
	if got := sender.sentTo(familyV6); got == firstV6 {
		t.Errorf("a full report did not re-test the unroutable family; a stale verdict would hide it forever")
	}
}

func TestOmitUnavailableFamilies(t *testing.T) {
	plan := probePlan{
		"region-900-v4": {{node: "900a", proto: probeIPv4}},
		"region-900-v6": {{node: "900a", proto: probeIPv6}, {node: "900a", proto: probeIPv6}},
		"region-901-v4": {{node: "901a", proto: probeIPv4}, {node: "901a", proto: probeIPv6}},
	}

	if got := omitUnavailableFamilies(plan, [numFamilies]bool{familyV4: true, familyV6: true}); len(got) != len(plan) {
		t.Errorf("both families available: got %d sets, want %d", len(got), len(plan))
	}

	// Neither family has a route: keep the plan. An empty plan would report
	// "UDP is blocked" without having sent anything.
	if got := omitUnavailableFamilies(plan, [numFamilies]bool{}); len(got) != len(plan) {
		t.Errorf("no family available: got %d sets, want the plan kept (%d)", len(got), len(plan))
	}
	got := omitUnavailableFamilies(plan, [numFamilies]bool{familyV4: true, familyV6: false})
	for name, probes := range got {
		for _, p := range probes {
			if p.proto == probeIPv6 {
				t.Errorf("set %q kept an IPv6 probe although IPv6 is unavailable", name)
			}
		}
	}
	if _, ok := got["region-900-v6"]; ok {
		t.Errorf("region-900-v6 survived although it holds only IPv6 probes")
	}
	if n := len(got["region-901-v4"]); n != 1 {
		t.Errorf("region-901-v4 kept %d probes; want 1 (the IPv4 one)", n)
	}
}
