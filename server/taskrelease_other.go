//go:build !unix

package server

import (
	"context"
	"errors"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// No per-task layout exists on this platform (tasklayout_other.go), so no release
// ever reaches these steps; they fail closed if one did.
func defaultReleaseSteps() releaseSteps {
	unsupported := errors.New("releasing an executor uid is not supported on this platform")
	return releaseSteps{
		reap:    func(uint32) error { return unsupported },
		ipc:     func(context.Context, uint32) error { return unsupported },
		files:   func(context.Context, *taskLayout, pgdb.TargetScopeRef, uint32) error { return unsupported },
		sweeper: execid.NotCleanSweeper{},
	}
}
