//go:build !linux

package execid

// currentEpoch has no container lifetime to read outside Linux; the executor
// privilege drop is Linux-only as well.
func currentEpoch() (Epoch, error) { return "", ErrNoEpoch }
