package agent

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
)

// Per-scope executor identities (docs/design/task-egress-isolation.md, 5.2). With
// the per-task layout every task and every chat session runs its agent processes
// and its file tool accesses under a uid of its own. The server installs a
// resolver here; the agent package asks it, for the scope of the run in ctx, for
// the identity of the file tools and for the environment entries that tell the
// Bash shim which uid to drop to. Without a resolver (the shared layout) the
// process-wide identity of SetFileToolIdentity and the shim's process environment
// apply, as before.

// ExecScope names what an agent process or a file access belongs to: a task, or a
// chat session (a conversation is the session "conv-<id>").
type ExecScope struct {
	TaskID    int64
	SessionID string
}

// Valid reports whether the scope names a task or a session.
func (s ExecScope) Valid() bool { return s.TaskID > 0 || s.SessionID != "" }

// ExecScopeOf is the scope of a run: its task, else its chat session.
func ExecScopeOf(ri RunInfo) ExecScope {
	if ri.TaskID > 0 {
		return ExecScope{TaskID: ri.TaskID}
	}
	return ExecScope{SessionID: ri.SessionID}
}

// ScopeIdentity is the identity of one scope's agent processes and file accesses.
// Env holds the "KEY=VALUE" entries a Bash of the scope needs (ARTEX_EXEC_UID and
// ARTEX_EXEC_GID): Norma layers them onto the shim's environment.
type ScopeIdentity struct {
	UID, GID uint32
	Env      []string
}

// ScopeIdentityResolver returns the identity of a scope. An error means the scope
// has none and nothing may run or be opened for it (fail closed).
type ScopeIdentityResolver func(ExecScope) (ScopeIdentity, error)

var scopeIdentityResolver atomic.Pointer[ScopeIdentityResolver]

// SetScopeIdentityResolver installs the per-scope identities; nil goes back to the
// process-wide identity (shared layout).
func SetScopeIdentityResolver(r ScopeIdentityResolver) {
	if r == nil {
		scopeIdentityResolver.Store(nil)
		return
	}
	scopeIdentityResolver.Store(&r)
}

// ScopedIdentities reports whether a per-scope resolver is installed.
func ScopedIdentities() bool { return scopeIdentityResolver.Load() != nil }

// errNoScope is returned for a run without a task or session under per-scope
// identities.
var errNoScope = errors.New("the run belongs to no task or chat session, so it has no executor identity")

// ScopeIdentityFor resolves the identity of scope. ok is false when no resolver is
// installed (shared layout); an error means the scope must not run anything.
func ScopeIdentityFor(scope ExecScope) (id ScopeIdentity, ok bool, err error) {
	r := scopeIdentityResolver.Load()
	if r == nil {
		return ScopeIdentity{}, false, nil
	}
	if !scope.Valid() {
		return ScopeIdentity{}, true, errNoScope
	}
	id, err = (*r)(scope)
	return id, true, err
}

// ScopeIdentityFromContext is ScopeIdentityFor the scope of the run in ctx.
func ScopeIdentityFromContext(ctx context.Context) (ScopeIdentity, bool, error) {
	return ScopeIdentityFor(ExecScopeOf(RunInfoFrom(ctx)))
}

// RunAsScopeFileIdentity runs fn as the file tool identity of the run in ctx: the
// scope's identity with per-scope identities, else the process-wide one
// (RunAsFileToolIdentity). When it returns an error, fn did not run.
func RunAsScopeFileIdentity(ctx context.Context, fn func()) error {
	id, ok, err := ScopeIdentityFromContext(ctx)
	if !ok {
		return RunAsFileToolIdentity(fn)
	}
	if err != nil {
		return err
	}
	return runWithFileIdentity(FileToolIdentity{UID: id.UID, GID: id.GID}, fn)
}

// withScopeBashEnv appends the scope identity's environment to env, the BashEnv
// of a run. When the scope has no identity nothing is added: the Bash shim then
// finds no executor identity and refuses to start the shell (fail closed).
func withScopeBashEnv(ctx context.Context, env []string) []string {
	id, ok, err := ScopeIdentityFromContext(ctx)
	if !ok {
		return env
	}
	if err != nil {
		slog.Warn("[agent] no executor identity for this run: its shell commands will be refused", "err", err)
		return env
	}
	return append(append(make([]string, 0, len(env)+len(id.Env)), env...), id.Env...)
}
