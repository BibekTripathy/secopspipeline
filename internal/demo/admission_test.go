package demo

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/auth"
	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/hook"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
)

const zero40 = "0000000000000000000000000000000000000000"

type admFixture struct {
	t        *testing.T
	cfg      *config.Config
	db       *store.DB
	upstream string
	user     auth.User
	adm      *Admission
	rev      string
}

func newAdmFixture(t *testing.T) *admFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	upstream := filepath.Join(dir, "data", "upstream", "d.git")
	cfg, _ := cfgFor(t, upstream)
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.Repos["acme/api"] = config.Repo{URL: filepath.Join(dir, "data", "upstream", "api.git")}
	if err := CheckStartup(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Demo.ResetInterval = 6 * time.Hour
	cfg.Demo.Caps.MaxHeldPushes = 3
	cfg.Demo.Caps.MaxUpstreamRefs = 4

	db, err := store.Open(ctx, cfg.DatabasePath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	u, err := EnsureVisitorUser(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	tree := gitOut(t, "-C", upstream, "hash-object", "-t", "tree", "-w", "--stdin")
	rev := gitOut(t, "-C", upstream, "commit-tree", tree, "-m", "seed")
	return &admFixture{
		t: t, cfg: cfg, db: db, upstream: upstream, user: u, rev: rev,
		adm: &Admission{Cfg: cfg, DB: db,
			Now: func() time.Time { return time.Date(2026, 12, 6, 13, 30, 0, 0, time.UTC) }},
	}
}

func (f *admFixture) addRef(name string) {
	f.t.Helper()
	gitOut(f.t, "-C", f.upstream, "update-ref", "refs/heads/"+name, f.rev)
}

func (f *admFixture) hold(id string) {
	f.t.Helper()
	err := f.db.CreateHeldPush(context.Background(), store.HeldPush{ID: id, Repo: "d", Ref: "refs/heads/try/" + id,
		NewRev: f.rev, ActorUserID: f.user.ID, QuarantinePath: "/x"})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *admFixture) admit(repo string, id auth.Identity, updates ...hook.RefUpdate) error {
	return f.adm.Admit(context.Background(), repo, id, updates)
}

func create(ref string) hook.RefUpdate {
	return hook.RefUpdate{OldRev: zero40, NewRev: "abc123", Ref: ref}
}

var (
	visitorID = auth.Identity{User: auth.User{Username: "demo-visitor:0123456789abcdef"}}
	tokenID   = auth.Identity{User: auth.User{Username: "alice"}, TokenID: "t1"}
)

func TestAdmitBranchRule(t *testing.T) {
	f := newAdmFixture(t)
	for _, ref := range []string{
		"refs/heads/try/x", "refs/heads/try/a.b_c-1", "refs/heads/try/" + strings.Repeat("a", 64),
	} {
		for _, id := range []auth.Identity{visitorID, tokenID} {
			if err := f.admit("d", id, create(ref)); err != nil {
				t.Errorf("%s as %s refused: %v", ref, id.User.Username, err)
			}
		}
	}

	refused := []struct{ ref, got string }{
		{"refs/heads/main", "refs/heads/main"},
		{"refs/heads/try", "refs/heads/try"},
		{"refs/heads/try/", "refs/heads/try/"},
		{"refs/heads/try/a/b", "refs/heads/try/a/b"},
		{"refs/heads/try/sp ace", "refs/heads/try/sp ace"},
		{"refs/heads/try/bad$", "refs/heads/try/bad$"},
		{"refs/heads/try/" + strings.Repeat("a", 65), "refs/heads/try/" + strings.Repeat("a", 65)},
		{"refs/tags/try/x", "refs/tags/try/x"},
		{"refs/heads/other/try/x", "refs/heads/other/try/x"},
	}
	for _, tc := range refused {
		for _, id := range []auth.Identity{visitorID, tokenID} {
			err := f.admit("d", id, create(tc.ref))
			want := "demo: only branches named try/<name> can be pushed here (got " + tc.got + ")"
			if err == nil || err.Error() != want {
				t.Errorf("%q as %s: err = %v, want %q", tc.ref, id.User.Username, err, want)
			}
		}
	}
}

func TestAdmitMasksCredentialShapedRefInMessage(t *testing.T) {
	f := newAdmFixture(t)
	key := "refs/heads/AKIAIOSFODNN7EXAMPLE"
	err := f.admit("d", visitorID, create(key))
	if err == nil {
		t.Fatal("expected a refusal")
	}
	if strings.Contains(err.Error(), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("message echoes a credential-shaped ref: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "demo: only branches named try/<name> can be pushed here (got ") {
		t.Errorf("message = %q", err)
	}
}

func TestAdmitRefusesDeletion(t *testing.T) {
	f := newAdmFixture(t)
	const want = "demo: deleting branches is not allowed here"
	for _, ref := range []string{"refs/heads/try/x", "refs/heads/main"} {
		err := f.admit("d", visitorID, hook.RefUpdate{OldRev: "abc123", NewRev: zero40, Ref: ref})
		if err == nil || err.Error() != want {
			t.Errorf("deleting %s: err = %v, want %q", ref, err, want)
		}
	}
	// One deletion among valid updates refuses the whole push.
	err := f.admit("d", tokenID, create("refs/heads/try/ok"),
		hook.RefUpdate{OldRev: "abc123", NewRev: zero40, Ref: "refs/heads/try/old"})
	if err == nil || err.Error() != want {
		t.Errorf("mixed push: err = %v, want %q", err, want)
	}
}

func TestAdmitOneBadRefRefusesWholePush(t *testing.T) {
	f := newAdmFixture(t)
	err := f.admit("d", visitorID, create("refs/heads/try/ok"), create("refs/heads/main"))
	if err == nil || !strings.Contains(err.Error(), "(got refs/heads/main)") {
		t.Errorf("err = %v", err)
	}
}

func TestAdmitHeldPushesCap(t *testing.T) {
	f := newAdmFixture(t)
	f.hold("h1")
	f.hold("h2")
	if err := f.admit("d", visitorID, create("refs/heads/try/x")); err != nil {
		t.Fatalf("2 pending of 3: %v", err)
	}
	f.hold("h3")
	const want = "demo is full, next reset at 2026-12-06 18:00 UTC"
	for _, id := range []auth.Identity{visitorID, tokenID} {
		err := f.admit("d", id, create("refs/heads/try/x"))
		if err == nil || err.Error() != want {
			t.Errorf("3 pending of 3 as %s: err = %v, want %q", id.User.Username, err, want)
		}
	}
	// Resolved holds do not count.
	if err := f.db.ResolveHeldPush(context.Background(), "h1", store.HeldRejected, f.user.ID, "no"); err != nil {
		t.Fatal(err)
	}
	if err := f.admit("d", visitorID, create("refs/heads/try/x")); err != nil {
		t.Errorf("after one hold was resolved: %v", err)
	}
}

func TestAdmitHeldCapCountsOnlyDemoRepos(t *testing.T) {
	f := newAdmFixture(t)
	for _, id := range []string{"h1", "h2", "h3"} {
		err := f.db.CreateHeldPush(context.Background(), store.HeldPush{ID: id, Repo: "acme/api", Ref: "refs/heads/main",
			NewRev: f.rev, ActorUserID: f.user.ID, QuarantinePath: "/x"})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := f.admit("d", visitorID, create("refs/heads/try/x")); err != nil {
		t.Errorf("holds in a non-demo repo filled the demo: %v", err)
	}
}

func TestAdmitUpstreamRefsCap(t *testing.T) {
	f := newAdmFixture(t)
	// Cap is 4. Two refs exist.
	f.addRef("try/a")
	f.addRef("try/b")
	if err := f.admit("d", visitorID, create("refs/heads/try/c"), create("refs/heads/try/d")); err != nil {
		t.Fatalf("2 existing + 2 new = 4 (== cap) must pass: %v", err)
	}
	const want = "demo is full, next reset at 2026-12-06 18:00 UTC"
	err := f.admit("d", visitorID, create("refs/heads/try/c"), create("refs/heads/try/d"), create("refs/heads/try/e"))
	if err == nil || err.Error() != want {
		t.Errorf("2 existing + 3 new = 5: err = %v, want %q", err, want)
	}
	// Pushing to refs that already exist creates nothing new.
	if err := f.admit("d", visitorID,
		hook.RefUpdate{OldRev: f.rev, NewRev: "abc123", Ref: "refs/heads/try/a"},
		hook.RefUpdate{OldRev: f.rev, NewRev: "abc123", Ref: "refs/heads/try/b"},
		create("refs/heads/try/c"), create("refs/heads/try/d")); err != nil {
		t.Errorf("updating existing refs plus 2 new (4 total): %v", err)
	}
	// A repeated ref in one push counts once.
	if err := f.admit("d", visitorID, create("refs/heads/try/c"), create("refs/heads/try/c")); err != nil {
		t.Errorf("duplicate ref: %v", err)
	}
	// Full upstream: every push is refused, even one that only moves a ref.
	f.addRef("try/c")
	f.addRef("try/d")
	f.addRef("try/e")
	err = f.admit("d", tokenID, hook.RefUpdate{OldRev: f.rev, NewRev: "abc123", Ref: "refs/heads/try/a"})
	if err == nil || err.Error() != want {
		t.Errorf("5 refs > cap 4, push that creates nothing: err = %v, want %q", err, want)
	}
}

func TestAdmitCapsUseTheConfiguredResetTime(t *testing.T) {
	f := newAdmFixture(t)
	f.cfg.Demo.ResetInterval = time.Hour
	f.cfg.Demo.Caps.MaxUpstreamRefs = 1
	f.addRef("try/a")
	f.addRef("try/b")
	err := f.admit("d", visitorID, create("refs/heads/try/c"))
	if want := "demo is full, next reset at 2026-12-06 14:00 UTC"; err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
	// The default clock works without Now.
	f.adm.Now = nil
	if err := f.admit("d", visitorID, create("refs/heads/try/c")); err == nil || !strings.HasPrefix(err.Error(), "demo is full, next reset at ") {
		t.Errorf("err = %v", err)
	}
}

func TestAdmitUnderCapsOK(t *testing.T) {
	f := newAdmFixture(t)
	f.hold("h1")
	f.addRef("try/a")
	if err := f.admit("d", visitorID, create("refs/heads/try/new")); err != nil {
		t.Errorf("under both caps: %v", err)
	}
}

func TestAdmitNonDemoRepoAlwaysNil(t *testing.T) {
	f := newAdmFixture(t)
	for _, id := range []string{"h1", "h2", "h3"} {
		f.hold(id)
	}
	for _, u := range []hook.RefUpdate{
		create("refs/heads/main"), create("refs/tags/v1"),
		{OldRev: "abc123", NewRev: zero40, Ref: "refs/heads/main"},
	} {
		if err := f.admit("acme/api", tokenID, u); err != nil {
			t.Errorf("non-demo repo, %+v: %v", u, err)
		}
	}
	if err := f.admit("unknown/repo", tokenID, create("refs/heads/main")); err != nil {
		t.Errorf("unknown repo: %v", err)
	}
}

func TestAdmitFailsClosedWhenTheUpstreamCannotBeRead(t *testing.T) {
	f := newAdmFixture(t)
	f.cfg.Repos["d"] = config.Repo{URL: filepath.Join(f.cfg.DataDir, "upstream", "missing.git"), Demo: true}
	err := f.admit("d", visitorID, create("refs/heads/try/x"))
	if err == nil || !strings.Contains(err.Error(), "could not check") {
		t.Errorf("err = %v, want a fail-closed refusal", err)
	}
}

func TestAdmitWorksWhenUpstreamIsFileURL(t *testing.T) {
	f := newAdmFixture(t)
	f.cfg.Repos["d"] = config.Repo{URL: "file://" + f.upstream, Demo: true}
	f.cfg.Demo.Caps.MaxUpstreamRefs = 1
	f.addRef("try/a")
	err := f.admit("d", visitorID, create("refs/heads/try/b"))
	if err == nil || !strings.HasPrefix(err.Error(), "demo is full") {
		t.Errorf("file:// upstream not counted: %v", err)
	}
}

func TestEnsureVisitorUser(t *testing.T) {
	ctx := context.Background()
	open := func() *store.DB {
		db, err := store.Open(ctx, filepath.Join(t.TempDir(), "g.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}

	t.Run("creates it disabled, once", func(t *testing.T) {
		db := open()
		u1, err := EnsureVisitorUser(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		if u1.Username != "demo-visitor" || !u1.Disabled || u1.ID == "" {
			t.Errorf("user = %+v", u1)
		}
		u2, err := EnsureVisitorUser(ctx, db)
		if err != nil || u2.ID != u1.ID {
			t.Errorf("second call = %+v, %v; want the same user", u2, err)
		}
		// No token can ever authenticate as it.
		secret, tok, err := auth.NewToken(u1.ID, "t", []auth.Scope{auth.ScopePush}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.CreateToken(ctx, tok); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Authenticate(ctx, secret); err == nil {
			t.Error("a token for the reserved user authenticated")
		}
	})

	t.Run("refuses an enabled user of that name", func(t *testing.T) {
		db := open()
		if _, err := db.CreateUser(ctx, auth.User{Username: "demo-visitor"}); err != nil {
			t.Fatal(err)
		}
		_, err := EnsureVisitorUser(ctx, db)
		if err == nil || !strings.Contains(err.Error(), "enabled") {
			t.Errorf("err = %v, want a clear refusal", err)
		}
	})

	t.Run("accepts an existing disabled user", func(t *testing.T) {
		db := open()
		want, err := db.CreateUser(ctx, auth.User{Username: "demo-visitor", Disabled: true})
		if err != nil {
			t.Fatal(err)
		}
		got, err := EnsureVisitorUser(ctx, db)
		if err != nil || got.ID != want.ID {
			t.Errorf("got %+v, %v", got, err)
		}
	})
}
