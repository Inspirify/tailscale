// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

// Oaken patch (OM-1309): the embedding process's own tunnel adapters,
// excluded by LUID rather than by description.
//
// Oaken's Windows client (github.com/Inspirify/oaken-mesh, apps/windows)
// runs tsnet in a service that owns a Wintun adapter with Oaken's own
// identity — GUID A71E11CD-3E22-4C04-AD39-76CB7AE6FA7B, description
// "Oaken Tunnel" — which matches neither WintunInterfaceDesc nor
// WintunInterfaceDesc0_14. When the product's "Browse from Home" gives
// that adapter the default route, the description-based predicates in
// notTailscaleInterface (and netns's isTailscaleInterface) treat it as a
// foreign interface: WindowsDefaultInterfaceIndex returns it, and the
// process's own sockets bind into its own tunnel. The process registers
// the adapter's LUID here instead — the LUID is the one identity a rename
// or a re-creation under the same GUID cannot drift.

import (
	"sync"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var (
	excludedLUIDsMu sync.Mutex
	excludedLUIDs   = map[winipcfg.LUID]bool{}
)

// ExcludeAdapterLUID registers luid as an adapter that is never the
// non-Tailscale default interface, whatever its description. Call it when
// the adapter is created — before it takes a default route; the monitor's
// own network-change notifications invalidate the cached default
// afterwards. Registering an LUID that no adapter carries is a no-op.
func ExcludeAdapterLUID(luid winipcfg.LUID) {
	excludedLUIDsMu.Lock()
	defer excludedLUIDsMu.Unlock()
	excludedLUIDs[luid] = true
}

// AdapterExcluded reports whether luid was registered by
// ExcludeAdapterLUID. netns's Windows predicate consults it too, so the
// default-interface lookup and the per-route binding exclude the same
// adapters.
func AdapterExcluded(luid winipcfg.LUID) bool {
	excludedLUIDsMu.Lock()
	defer excludedLUIDsMu.Unlock()
	return excludedLUIDs[luid]
}
