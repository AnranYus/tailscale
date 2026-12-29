// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import (
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestIssue1416RIB(t *testing.T) {
	const ribHex = `32 00 05 10 30 00 00 00 00 00 00 00 04 00 00 00 14 12 04 00 06 03 06 00 65 6e 30 ac 87 a3 19 7f 82 00 00 00 0e 12 00 00 00 00 06 00 91 e0 f0 01 00 00`
	rtmMsg, err := hex.DecodeString(strings.ReplaceAll(ribHex, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rtmMsg)
	if err != nil {
		t.Logf("ParseRIB: %v", err)
		t.Skip("skipping on known failure; see https://github.com/tailscale/tailscale/issues/1416")
		t.Fatal(err)
	}
	t.Logf("Got: %#v", msgs)
}

func TestSkipRouteMessage(t *testing.T) {
	m := &darwinRouteMon{logf: t.Logf}
	dst := &route.Inet6Addr{IP: [16]byte{0x26, 0x07}} // 2607:: (global unicast)
	tests := []struct {
		name string
		msg  *route.RouteMessage
		want bool
	}{
		{
			name: "rtm_miss",
			msg:  &route.RouteMessage{Type: unix.RTM_MISS, Addrs: []route.Addr{unix.RTAX_DST: dst}},
			want: true,
		},
		{
			name: "rtm_add",
			msg:  &route.RouteMessage{Type: unix.RTM_ADD, Addrs: []route.Addr{unix.RTAX_DST: dst}},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.skipRouteMessage(tt.msg); got != tt.want {
				t.Errorf("skipRouteMessage = %v; want %v", got, tt.want)
			}
		})
	}
}

func TestIsInterestingInterface(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"en0", true},
		{"en7", true},
		{"bridge", true},
		{"bridge0", true}, // Thunderbolt Bridge
		{"bridge1", true},
		{"bridge99", true},
		{"bridge100", false},
		{"bridge108", false},
		{"vmenet0", false},
		{"vmenet12", false},
		{"utun4", false},
		{"lo0", false},
	}
	for _, tt := range tests {
		if got := isInterestingInterface(tt.name); got != tt.want {
			t.Errorf("isInterestingInterface(%q) = %v; want %v", tt.name, got, tt.want)
		}
	}
}

// TestVMInterfaceChangeDoesNotRebind verifies that starting or stopping a
// virtual machine doesn't count as a link change that requires a rebind, while
// the same change on an interface that can be an uplink still does.
func TestVMInterfaceChangeDoesNotRebind(t *testing.T) {
	state := func(extra ...string) *State {
		s := &State{
			HaveV4:                true,
			DefaultRouteInterface: "en7",
			Interface:             map[string]Interface{},
			InterfaceIPs:          map[string][]netip.Prefix{},
		}
		add := func(name, pfx string) {
			s.Interface[name] = Interface{Interface: &net.Interface{Name: name, Flags: net.FlagUp}}
			s.InterfaceIPs[name] = []netip.Prefix{netip.MustParsePrefix(pfx)}
		}
		add("en7", "10.0.0.2/24")
		for _, name := range extra {
			add(name, "192.168.215.1/24")
		}
		return s
	}
	tests := []struct {
		name  string
		iface string
		want  bool
	}{
		{"vm_bridge", "bridge101", false},
		{"vm_nic", "vmenet1", false},
		{"thunderbolt_bridge", "bridge0", true},
		{"ethernet", "en8", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			without, with := state(), state(tt.iface)
			for _, dir := range []struct {
				name     string
				old, new *State
			}{
				{"added", without, with},
				{"removed", with, without},
			} {
				cd, err := NewChangeDelta(dir.old, dir.new, 0, true)
				if err != nil {
					t.Fatal(err)
				}
				if cd.RebindLikelyRequired != tt.want {
					t.Errorf("%s %s: RebindLikelyRequired = %v; want %v", tt.iface, dir.name, cd.RebindLikelyRequired, tt.want)
				}
			}
		})
	}
}
