package agent

import (
	"context"

	"github.com/Autumn-27/norma/agentcore"
)

// Norma's background-task output (design 5.3, "P1c status"): every session
// writes the output of its background shells to <TMPDIR>/norma/<session>/tasks,
// files root 0600 opened by the server (the agent process only gets the
// descriptor). Under per-scope identities the base is root:root 0711, so no uid
// can list the sessions or squat the path before the server creates it, and a
// session's directories are root:T 0750 for its scope's gid T. Norma itself is
// unchanged: the ownership is set around agentcore.NewSession.

// newAgentSession is agentcore.NewSession with the ownership of the session's
// background-task directory set for the scope of the run in ctx.
func newAgentSession(ctx context.Context, opts agentcore.Options) *agentcore.Session {
	prepareNormaBase()
	s := agentcore.NewSession(opts)
	shareNormaSession(ctx, s.SessionID())
	return s
}
