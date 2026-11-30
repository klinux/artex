//go:build !unix

package server

import (
	"context"
	"errors"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// taskLayout: the per-task layout needs unix ownership; ApplyTaskLayout never
// installs one here.
type taskLayout struct{}

func (l *taskLayout) scopePriv(ExecPrivilege, execid.Identity) (ExecPrivilege, error) {
	return ExecPrivilege{}, errExecUnsupported
}

func (l *taskLayout) untaskedPriv(ExecPrivilege) (ExecPrivilege, error) {
	return ExecPrivilege{}, errExecUnsupported
}

func (l *taskLayout) adoptScope(pgdb.TargetScopeRef, execid.Identity) error {
	return errExecUnsupported
}

func livePolicedUIDs(func(uint32) bool) ([]uint32, error) {
	return nil, errors.New("listing processes by uid is not supported on this platform")
}

func reapExecUID(uint32) error {
	return errors.New("reaping an executor uid is not supported on this platform")
}

// ApplyTaskLayout: without unix credentials the per-task layout cannot exist; a
// per-task request fails (ResolveTaskIsolation never asks for it without the
// privilege drop, which is never enabled here).
func ApplyTaskLayout(ctx context.Context, m *Manager, priv ExecPrivilege, dataDir string) error {
	if m.TaskIsolation().Layout == execid.LayoutPerTask && priv.Enabled {
		return errExecUnsupported
	}
	return nil
}

// RevertTaskLayout: there is no per-task layout on this platform.
func RevertTaskLayout(ctx context.Context, pg *pgdb.DB, mode execid.Mode, priv ExecPrivilege, dataDir string) error {
	return errExecUnsupported
}
