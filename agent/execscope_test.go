package agent

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestExecScopeOf(t *testing.T) {
	if s := ExecScopeOf(RunInfo{TaskID: 4, IntentID: 9, SessionID: "x"}); s != (ExecScope{TaskID: 4}) {
		t.Fatalf("task run: %+v", s)
	}
	if s := ExecScopeOf(RunInfo{SessionID: "conv-3"}); s != (ExecScope{SessionID: "conv-3"}) || !s.Valid() {
		t.Fatalf("chat run: %+v", s)
	}
	if (ExecScope{}).Valid() {
		t.Fatal("empty scope is valid")
	}
}

func TestScopeIdentityResolver(t *testing.T) {
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7})
	// Without a resolver: the shared layout, nothing added, the process-wide file
	// identity (none here) applies.
	SetScopeIdentityResolver(nil)
	if _, ok, err := ScopeIdentityFromContext(ctx); ok || err != nil {
		t.Fatalf("no resolver: %v %v", ok, err)
	}
	if env := withScopeBashEnv(ctx, []string{"A=1"}); !slices.Equal(env, []string{"A=1"}) {
		t.Fatalf("no resolver env: %v", env)
	}
	ran := false
	if err := RunAsScopeFileIdentity(ctx, func() { ran = true }); err != nil || !ran {
		t.Fatalf("no resolver file identity: %v %v", ran, err)
	}

	var asked []ExecScope
	SetScopeIdentityResolver(func(s ExecScope) (ScopeIdentity, error) {
		asked = append(asked, s)
		if s.TaskID == 7 {
			return ScopeIdentity{UID: 24007, GID: 24007, Env: []string{"ARTEX_EXEC_UID=24007"}}, nil
		}
		return ScopeIdentity{}, errors.New("no uid")
	})
	t.Cleanup(func() { SetScopeIdentityResolver(nil) })
	if env := withScopeBashEnv(ctx, []string{"A=1"}); !slices.Equal(env, []string{"A=1", "ARTEX_EXEC_UID=24007"}) {
		t.Fatalf("scope env: %v", env)
	}
	other := WithRunInfo(context.Background(), RunInfo{TaskID: 8})
	if env := withScopeBashEnv(other, []string{"A=1"}); !slices.Equal(env, []string{"A=1"}) {
		t.Fatalf("a scope without a uid got an identity: %v", env)
	}
	// Fail closed: no scope, or a scope without a uid, runs nothing.
	for name, c := range map[string]context.Context{"no scope": context.Background(), "no uid": other} {
		ran := false
		if err := RunAsScopeFileIdentity(c, func() { ran = true }); err == nil || ran {
			t.Errorf("%s: file tool ran (%v)", name, err)
		}
	}
	if !slices.Contains(asked, ExecScope{TaskID: 7}) {
		t.Fatalf("resolver calls: %v", asked)
	}
}
