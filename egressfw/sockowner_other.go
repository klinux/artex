//go:build !linux

package egressfw

import "net/netip"

func socketOwner(netip.AddrPort, netip.AddrPort) (uint32, error) { return 0, ErrUnsupported }

func probeSocketOwner() error { return ErrUnsupported }
