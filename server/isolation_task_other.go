//go:build !unix

package server

import "context"

// TaskIsolationSelfTest: the per-task layout never exists on this platform.
func TaskIsolationSelfTest(ctx context.Context, m *Manager, priv ExecPrivilege, t IsolationTargets) error {
	return nil
}
