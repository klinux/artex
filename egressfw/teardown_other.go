//go:build !linux

package egressfw

func flushConntrack(FlowFilter) (int, error) { return 0, ErrUnsupported }

func destroySockets(FlowFilter) (int, error) { return 0, ErrUnsupported }
