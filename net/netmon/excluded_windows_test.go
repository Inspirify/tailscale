// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

// The Oaken exclusion seam's tests (OM-1309): the registered LUID leaves
// both predicates, the unregistered one does not — the second half is the
// assertion that goes red if the exclusion is ever dropped, since a new
// adapter LUID the shell never registered must keep today's (description-
// based) behaviour.

import (
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestExcludeAdapterLUID(t *testing.T) {
	const luid winipcfg.LUID = 0x1234567890

	if AdapterExcluded(luid) {
		t.Fatal("an unregistered LUID is excluded; want eligible (the description rule's behaviour)")
	}
	iface := &winipcfg.IPAdapterAddresses{LUID: luid}
	iface.IfType = winipcfg.IfTypePropVirtual
	if !notTailscaleInterface(iface) {
		t.Fatal("an unregistered virtual adapter was excluded; want eligible")
	}

	ExcludeAdapterLUID(luid)
	if !AdapterExcluded(luid) {
		t.Fatal("the registered LUID is not excluded")
	}
	if notTailscaleInterface(iface) {
		t.Fatal("the registered adapter stayed eligible; the exclusion did not hold")
	}
}
