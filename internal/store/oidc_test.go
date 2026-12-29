package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func oidcFixture(t *testing.T) (*Store, context.Context) {
	t.Helper()
	s, _ := openTemp(t)
	ctx := context.Background()
	for _, u := range []User{
		{ID: "u1", Name: "alice", Role: RoleMember, PasswordHash: "h", CreatedAt: now()},
		{ID: "u2", Name: "bob", Role: RoleMember, PasswordHash: "h", CreatedAt: now()},
	} {
		if err := s.Users().Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	return s, ctx
}

const testIssuer = "https://sso.example.com/realms/acme"

func TestOIDCIdentities(t *testing.T) {
	s, ctx := oidcFixture(t)
	ids := s.OIDCIdentities()
	if err := ids.Link(ctx, OIDCIdentity{Issuer: testIssuer, Subject: "sub-a", UserID: "u1", CreatedAt: now()}); err != nil {
		t.Fatal(err)
	}
	got, err := ids.Get(ctx, testIssuer, "sub-a")
	if err != nil || got.UserID != "u1" || got.LastLogin != nil {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, err := ids.Get(ctx, testIssuer, "sub-x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown pair: %v", err)
	}
	if _, err := ids.Get(ctx, "https://other.example.com", "sub-a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("same subject at another issuer: %v", err)
	}

	for name, id := range map[string]OIDCIdentity{
		"pair linked to another user":     {Issuer: testIssuer, Subject: "sub-a", UserID: "u2"},
		"second link of a user at issuer": {Issuer: testIssuer, Subject: "sub-b", UserID: "u1"},
	} {
		id.CreatedAt = now()
		if err := ids.Link(ctx, id); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := ids.Link(ctx, OIDCIdentity{Issuer: "https://other.example.com", Subject: "sub-a", UserID: "u1", CreatedAt: now()}); err != nil {
		t.Errorf("a link per issuer: %v", err)
	}
	if err := ids.Link(ctx, OIDCIdentity{Issuer: testIssuer, Subject: "sub-c", UserID: "nobody", CreatedAt: now()}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if err := ids.Link(ctx, OIDCIdentity{Issuer: testIssuer, Subject: "", UserID: "u2", CreatedAt: now()}); err == nil {
		t.Error("empty subject accepted")
	}

	at := now().Add(time.Minute)
	if err := ids.TouchLogin(ctx, testIssuer, "sub-a", at); err != nil {
		t.Fatal(err)
	}
	if got, _ := ids.Get(ctx, testIssuer, "sub-a"); got.LastLogin == nil || !got.LastLogin.Equal(at) {
		t.Errorf("last login: %+v", got.LastLogin)
	}
	if err := ids.TouchLogin(ctx, testIssuer, "sub-x", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("touch unknown pair: %v", err)
	}

	list, err := ids.ByUser(ctx, "u1")
	if err != nil || len(list) != 2 || list[0].Issuer != "https://other.example.com" || list[1].Issuer != testIssuer {
		t.Fatalf("by user, ordered by issuer: %+v %v", list, err)
	}
	if err := ids.Unlink(ctx, "u1", testIssuer); err != nil {
		t.Fatal(err)
	}
	if err := ids.Unlink(ctx, "u1", testIssuer); !errors.Is(err, ErrNotFound) {
		t.Errorf("unlink twice: %v", err)
	}
	if _, err := ids.Get(ctx, testIssuer, "sub-a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("pair after unlink: %v", err)
	}

	// Deleting the user removes its links.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = 'u1'`); err != nil {
		t.Fatal(err)
	}
	if list, err := ids.ByUser(ctx, "u1"); err != nil || len(list) != 0 {
		t.Errorf("links of a deleted user: %+v %v", list, err)
	}
}

func TestOIDCGroupsReplace(t *testing.T) {
	s, ctx := oidcFixture(t)
	g := s.OIDCGroups()
	changed, err := g.Replace(ctx, "u1", []string{"eng", "ops", "eng"})
	if err != nil || !changed {
		t.Fatalf("first replace: %v %v", changed, err)
	}
	if got, _ := g.Of(ctx, "u1"); !slices.Equal(got, []string{"eng", "ops"}) {
		t.Errorf("stored groups: %v", got)
	}
	if changed, err := g.Replace(ctx, "u1", []string{"ops", "eng"}); err != nil || changed {
		t.Errorf("same set in another order: changed=%v %v", changed, err)
	}
	if _, err := g.Replace(ctx, "u2", []string{"eng"}); err != nil {
		t.Fatal(err)
	}
	if m, _ := g.Members(ctx, "eng"); !slices.Equal(m, []string{"u1", "u2"}) {
		t.Errorf("members of eng: %v", m)
	}
	if changed, err := g.Replace(ctx, "u1", nil); err != nil || !changed {
		t.Fatalf("clear: %v %v", changed, err)
	}
	if got, _ := g.Of(ctx, "u1"); len(got) != 0 {
		t.Errorf("groups after clear: %v", got)
	}
	if m, _ := g.Members(ctx, "eng"); !slices.Equal(m, []string{"u2"}) {
		t.Errorf("members after clear: %v", m)
	}
	if _, err := g.Replace(ctx, "nobody", []string{"eng"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = 'u2'`); err != nil {
		t.Fatal(err)
	}
	if m, _ := g.Members(ctx, "eng"); len(m) != 0 {
		t.Errorf("groups of a deleted user: %v", m)
	}
}

// TestOIDCGroupsReplaceIsAtomic: a replacement inside a transaction
// that fails afterwards leaves the previous set as it was.
func TestOIDCGroupsReplaceIsAtomic(t *testing.T) {
	s, ctx := oidcFixture(t)
	if _, err := s.OIDCGroups().Replace(ctx, "u1", []string{"eng"}); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := s.InTx(ctx, func(tx *Store) error {
		if changed, err := tx.OIDCGroups().Replace(ctx, "u1", []string{"ops"}); err != nil || !changed {
			t.Fatalf("replace in tx: %v %v", changed, err)
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx: %v", err)
	}
	if got, _ := s.OIDCGroups().Of(ctx, "u1"); !slices.Equal(got, []string{"eng"}) {
		t.Errorf("groups after rollback: %v", got)
	}
	// A replacement for a user that is gone fails as a whole, too.
	if _, err := s.OIDCGroups().Replace(ctx, "nobody", []string{"a", "b"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if m, _ := s.OIDCGroups().Members(ctx, "a"); len(m) != 0 {
		t.Errorf("rows left by a failed replace: %v", m)
	}
}

// TestMigration0010 applies the OIDC tables to a database that stopped
// at schema version 9 and holds a user.
func TestMigration0010(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	if err := s.Users().Create(ctx, User{ID: "u1", Name: "alice", Role: RoleAdmin, PasswordHash: "h", CreatedAt: now()}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{`DROP INDEX oidc_groups_name`, `DROP TABLE oidc_groups`, `DROP TABLE oidc_identities`} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Meta().Set(ctx, SchemaVersionKey, "9"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s.Close() }()
	if v, err := s.SchemaVersion(ctx); err != nil || v != 10 {
		t.Fatalf("schema version: %d %v", v, err)
	}
	if u, err := s.Users().GetByName(ctx, "alice"); err != nil || u.ID != "u1" {
		t.Errorf("user after migration: %+v %v", u, err)
	}
	if err := s.OIDCIdentities().Link(ctx, OIDCIdentity{Issuer: testIssuer, Subject: "s", UserID: "u1", CreatedAt: now()}); err != nil {
		t.Errorf("link on the migrated schema: %v", err)
	}
	if _, err := s.OIDCGroups().Replace(ctx, "u1", []string{"eng"}); err != nil {
		t.Errorf("groups on the migrated schema: %v", err)
	}
}

func TestUsersRoleAndAdminCount(t *testing.T) {
	s, ctx := oidcFixture(t)
	if n, err := s.Users().CountEnabledAdmins(ctx); err != nil || n != 0 {
		t.Fatalf("no admins yet: %d %v", n, err)
	}
	if err := s.Users().SetRole(ctx, "u1", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Users().GetByID(ctx, "u1"); u.Role != RoleAdmin {
		t.Errorf("role: %q", u.Role)
	}
	if n, _ := s.Users().CountEnabledAdmins(ctx); n != 1 {
		t.Errorf("admins: %d", n)
	}
	if err := s.Users().SetDisabled(ctx, "u1", true); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Users().GetByID(ctx, "u1"); !u.Disabled {
		t.Error("not disabled")
	}
	if n, _ := s.Users().CountEnabledAdmins(ctx); n != 0 {
		t.Errorf("a disabled admin counted: %d", n)
	}
	if err := s.Users().SetRole(ctx, "nobody", RoleMember); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if err := s.Users().SetDisabled(ctx, "nobody", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("disable unknown user: %v", err)
	}
}
