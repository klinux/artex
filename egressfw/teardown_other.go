//go:build !linux

package egressfw

func flushConntrack(flowSelector) (int, error) { return 0, ErrUnsupported }

func destroySockets(flowSelector) (int, error) { return 0, ErrUnsupported }

func probeTeardown() error { return ErrUnsupported }
