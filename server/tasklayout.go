package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// Per-task layout, phase P1b of docs/design/task-egress-isolation.md (sections
// 5.2, 5.3 and 5.11): with exec_layout = per-task every task and conversation runs
// its agent processes and file tool accesses under its own uid, and its
// directories belong to that uid. This file holds the platform-independent part:
// mapping a run to its scope and its ExecPrivilege. The directories, the
// migration and the reap are in tasklayout_unix.go, the release of a scope's uid
// in taskrelease.go.

// convSessionPrefix is the chat session id prefix of a conversation (convBusyKey).
const convSessionPrefix = "conv-"

// targetScopeOf maps the scope of an agent run to the scope that holds a uid: a
// task, or the conversation of a "conv-<id>" chat session. Any other session has
// no identity.
func targetScopeOf(s agent.ExecScope) (pgdb.TargetScopeRef, error) {
	if s.TaskID > 0 {
		return pgdb.TargetScopeRef{TaskID: s.TaskID}, nil
	}
	if digits, ok := strings.CutPrefix(s.SessionID, convSessionPrefix); ok {
		if id, err := strconv.ParseInt(digits, 10, 64); err == nil && id > 0 && strconv.FormatInt(id, 10) == digits {
			return pgdb.TargetScopeRef{ConversationID: id}, nil
		}
	}
	if !s.Valid() {
		return pgdb.TargetScopeRef{}, fmt.Errorf("the run belongs to no task or conversation")
	}
	return pgdb.TargetScopeRef{}, fmt.Errorf("the chat session %q belongs to no conversation", s.SessionID)
}

// PerTaskLayout reports whether the per-task layout is in force: every task and
// conversation runs as its own uid.
func (m *Manager) PerTaskLayout() bool {
	return m.identities != nil && m.identities.layout != nil
}

// execPrivFor returns the identity an agent process of the run in ctx is
// started with (custom tools, stdio MCP servers, the shared browser). With the
// shared layout it is the one executor identity. With the per-task layout it is
// the scope's uid; ctx without a task or session (MCP discovery, a tool test from
// the UI) gets the untasked executor, and a scope without a uid is refused.
func (s *Server) execPrivFor(ctx context.Context) (ExecPrivilege, error) {
	return s.m.execPrivForScope(s.execPriv, agent.ExecScopeOf(agent.RunInfoFrom(ctx)), false)
}

// execPrivForScope is execPrivFor for a scope. allocate gives the scope its uid
// when it has none yet (the operator opening the shared browser for a task that
// has not run).
func (m *Manager) execPrivForScope(base ExecPrivilege, es agent.ExecScope, allocate bool) (ExecPrivilege, error) {
	if !base.Enabled || !m.PerTaskLayout() {
		return base, nil
	}
	l := m.identities.layout
	if !es.Valid() {
		if err := m.firewallSpawnCheck(uint32(base.UID)); err != nil {
			return ExecPrivilege{}, err
		}
		return l.untaskedPriv(base)
	}
	scope, err := targetScopeOf(es)
	if err != nil {
		return ExecPrivilege{}, fmt.Errorf("no executor identity: %w", err)
	}
	var id execid.Identity
	if allocate {
		var ok bool
		if id, ok, err = m.EnsureTaskIdentity(context.Background(), scope); err != nil {
			return ExecPrivilege{}, err
		} else if !ok {
			return ExecPrivilege{}, fmt.Errorf("%s has no executor identity", scopeLabel(scope))
		}
	} else {
		var ok bool
		if id, ok = m.TaskIdentity(scope); !ok {
			return ExecPrivilege{}, fmt.Errorf("%s has no executor identity: it was not admitted under task isolation", scopeLabel(scope))
		}
	}
	return l.scopePriv(base, id)
}

// adoptScopeFiles gives the scope's directories to its uid, allocating one when it
// has none (an archive restore). Nothing happens with the shared layout.
func (m *Manager) adoptScopeFiles(ctx context.Context, scope pgdb.TargetScopeRef) error {
	if !m.PerTaskLayout() {
		return nil
	}
	id, ok, err := m.EnsureTaskIdentity(ctx, scope)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s has no executor identity", scopeLabel(scope))
	}
	return m.identities.layout.adoptScope(scope, id)
}
