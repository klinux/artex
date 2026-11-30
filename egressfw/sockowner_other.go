//go:build !linux

package egressfw

import "net/netip"

func socketOwner(netip.AddrPort, netip.AddrPort) (uint32, error) { return 0, ErrUnsupported }

func probeSocketOwner() error { return ErrUnsupported }

func udpSocketOwner(netip.AddrPort, netip.AddrPort) (uint32, error) { return 0, ErrUnsupported }

func probeUDPSocketOwner() error { return ErrUnsupported }

func sourceOwner(uint8, netip.AddrPort) (uint32, error) { return 0, ErrUnsupported }
