package control

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sira-labs/thawr/internal/store"
)

const testIssuer = "https://sso.example.com/realms/acme"

type oidcEnv struct {
	st      *store.Store
	users   *Users
	logins  *OIDCLogins
	changes int
}

func newOIDCEnv(t *testing.T, rules OIDCRules) *oidcEnv {
	t.Helper()
	st := openStore(t)
	clk := newClock()
	users, err := NewUsers(st, clk.Now, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	audit := NewAuditor(clk.Now)
	users.WithAuditor(audit)
	if rules.Issuer == "" {
		rules.Issuer = testIssuer
	}
	env := &oidcEnv{st: st, users: users}
	env.logins = NewOIDCLogins(st, rules, clk.Now, quietLogger()).WithAuditor(audit).OnGroupsChanged(func() { env.changes++ })
	return env
}

func ident(sub, name string, groups ...string) ExternalIdentity {
	return ExternalIdentity{Issuer: testIssuer, Subject: sub, Username: name, Groups: groups}
}

func (e *oidcEnv) groupsOf(t *testing.T, userID string) []string {
	t.Helper()
	g, err := e.st.OIDCGroups().Of(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func wantRefused(t *testing.T, err error, mention string) {
	t.Helper()
	if !errors.Is(err, ErrIdentityRefused) || !strings.Contains(err.Error(), mention) {
		t.Fatalf("error %v, want a refusal mentioning %q", err, mention)
	}
}

func TestOIDCMapKnownSubject(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true})
	ctx := context.Background()
	u, err := env.logins.Login(ctx, ident("sub-1", "Alice.Smith", "eng"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "alice-smith" || u.Role != store.RoleMember || u.PasswordHash != NoPasswordHash {
		t.Fatalf("created user: %+v", u)
	}
	if g := env.groupsOf(t, u.ID); !slices.Equal(g, []string{"eng"}) || env.changes != 1 {
		t.Errorf("groups %v, changes %d", g, env.changes)
	}
	// The provider renamed her; the subject still finds the same user,
	// whose name does not change.
	again, err := env.logins.Login(ctx, ident("sub-1", "alice.jones", "eng"))
	if err != nil || again.ID != u.ID || again.Name != "alice-smith" {
		t.Fatalf("second login: %+v %v", again, err)
	}
	if env.changes != 1 {
		t.Errorf("unchanged groups reported a change: %d", env.changes)
	}
	link, err := env.st.OIDCIdentities().Get(ctx, testIssuer, "sub-1")
	if err != nil || link.LastLogin == nil {
		t.Errorf("link after login: %+v %v", link, err)
	}
	// A token for another issuer is refused even with a known subject.
	other := ident("sub-1", "alice")
	other.Issuer = "https://evil.example.com"
	_, err = env.logins.Login(ctx, other)
	wantRefused(t, err, "another issuer")
	_, err = env.logins.Login(ctx, ident("", "alice"))
	wantRefused(t, err, "no subject")
}

func TestOIDCMapRefusesTakenName(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true})
	ctx := context.Background()
	local := mustUser(t, env.users, "alice", store.RoleAdmin)
	_, err := env.logins.Login(ctx, ident("sub-1", "alice"))
	wantRefused(t, err, "local user named alice exists")
	if links, _ := env.st.OIDCIdentities().ByUser(ctx, local.ID); len(links) != 0 {
		t.Fatalf("a taken name was linked: %+v", links)
	}
	// After an admin links the identity, it logs in as that user.
	if err := env.st.OIDCIdentities().Link(ctx, store.OIDCIdentity{Issuer: testIssuer, Subject: "sub-1", UserID: local.ID, CreatedAt: newClock().Now()}); err != nil {
		t.Fatal(err)
	}
	u, err := env.logins.Login(ctx, ident("sub-1", "alice"))
	if err != nil || u.ID != local.ID || u.Role != store.RoleAdmin {
		t.Fatalf("linked login: %+v %v", u, err)
	}

	for _, name := range []string{"", "  ", "bob smith", strings.Repeat("x", 64), "émile"} {
		_, err := env.logins.Login(ctx, ident("sub-"+name, name))
		if !errors.Is(err, ErrIdentityRefused) {
			t.Errorf("name %q: %v", name, err)
		}
	}
}

func TestOIDCCreateUsersOff(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: false})
	_, err := env.logins.Login(context.Background(), ident("sub-1", "alice"))
	wantRefused(t, err, "not linked")
	if n, _ := env.st.Users().Count(context.Background()); n != 0 {
		t.Errorf("a user was created: %d", n)
	}
}

func TestOIDCAllowedGroups(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true, AllowedGroups: []string{"staff"}})
	ctx := context.Background()
	_, err := env.logins.Login(ctx, ident("sub-1", "alice", "eng"))
	wantRefused(t, err, "not in a group allowed")
	if n, _ := env.st.Users().Count(ctx); n != 0 {
		t.Fatalf("an outsider was created: %d", n)
	}
	if _, err := env.logins.Login(ctx, ident("sub-1", "alice", "staff", "eng")); err != nil {
		t.Fatal(err)
	}
}

func TestOIDCRefusedLoginClearsGroups(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true, AllowedGroups: []string{"staff"}})
	ctx := context.Background()
	u, err := env.logins.Login(ctx, ident("sub-1", "alice", "staff", "eng"))
	if err != nil {
		t.Fatal(err)
	}
	changes := env.changes
	// She left staff at the provider: the login is refused, and the
	// groups stored for her are gone with it.
	_, err = env.logins.Login(ctx, ident("sub-1", "alice", "eng"))
	wantRefused(t, err, "not in a group allowed")
	if g := env.groupsOf(t, u.ID); len(g) != 0 {
		t.Errorf("groups after a refused login: %v", g)
	}
	if env.changes != changes+1 {
		t.Errorf("the clearing was not reported: %d -> %d", changes, env.changes)
	}
}

func TestOIDCInvalidGroupsClearKnownIdentity(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true})
	ctx := context.Background()
	u, err := env.logins.Login(ctx, ident("sub-1", "alice", "staff", "eng"))
	if err != nil {
		t.Fatal(err)
	}
	changes := env.changes
	// A verified token whose groups claim is unusable refuses the login
	// even without allowed_groups, and the old groups do not survive it.
	_, err = env.logins.Login(ctx, ident("sub-1", "alice", "staff", "has space"))
	wantRefused(t, err, "unusable")
	if g := env.groupsOf(t, u.ID); len(g) != 0 {
		t.Errorf("groups after a rejected claim: %v", g)
	}
	if env.changes != changes+1 {
		t.Errorf("the clearing was not reported: %d -> %d", changes, env.changes)
	}
	got, err := env.st.Audit().List(ctx, store.AuditQuery{Action: AuditLoginFailed})
	if err != nil || len(got) != 1 || !strings.Contains(got[0].Details["reason"], "unusable") {
		t.Errorf("refusal audit: %+v %v", got, err)
	}
}

func TestOIDCAdminGroupsKeepLastAdmin(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true, AdminGroups: []string{"admins"}})
	ctx := context.Background()
	a, err := env.logins.Login(ctx, ident("sub-a", "alice", "admins"))
	if err != nil || a.Role != store.RoleAdmin {
		t.Fatalf("admin by group: %+v %v", a, err)
	}
	b, err := env.logins.Login(ctx, ident("sub-b", "bob", "admins"))
	if err != nil || b.Role != store.RoleAdmin {
		t.Fatalf("second admin: %+v %v", b, err)
	}
	// Bob leaves admins: with Alice still an admin he is demoted.
	b, err = env.logins.Login(ctx, ident("sub-b", "bob"))
	if err != nil || b.Role != store.RoleMember {
		t.Fatalf("demotion: %+v %v", b, err)
	}
	// Alice leaves too, but she is the last admin and stays one.
	a, err = env.logins.Login(ctx, ident("sub-a", "alice"))
	if err != nil || a.Role != store.RoleAdmin {
		t.Fatalf("last admin demoted: %+v %v", a, err)
	}
	// Back in the group, Bob is promoted again.
	if b, err = env.logins.Login(ctx, ident("sub-b", "bob", "admins")); err != nil || b.Role != store.RoleAdmin {
		t.Fatalf("promotion: %+v %v", b, err)
	}
}

func TestOIDCRolesUntouchedWithoutAdminGroups(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true})
	ctx := context.Background()
	u, err := env.logins.Login(ctx, ident("sub-1", "alice", "admins"))
	if err != nil || u.Role != store.RoleMember {
		t.Fatalf("new user: %+v %v", u, err)
	}
	if err := env.st.Users().SetRole(ctx, u.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if u, err = env.logins.Login(ctx, ident("sub-1", "alice")); err != nil || u.Role != store.RoleAdmin {
		t.Fatalf("a local role was changed by a login: %+v %v", u, err)
	}
}

func TestOIDCDisabledUserRefused(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true})
	ctx := context.Background()
	u, err := env.logins.Login(ctx, ident("sub-1", "alice", "staff"))
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.Users().SetDisabled(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	// Valid or not, the claim of a disabled user is not kept, and the
	// stored groups go so a later enable does not bring them back.
	for _, groups := range [][]string{{"staff"}, {"has space"}} {
		if _, err := env.st.OIDCGroups().Replace(ctx, u.ID, []string{"staff"}); err != nil {
			t.Fatal(err)
		}
		_, err = env.logins.Login(ctx, ident("sub-1", "alice", groups...))
		wantRefused(t, err, "")
		if g := env.groupsOf(t, u.ID); len(g) != 0 {
			t.Errorf("groups of a disabled user after %v: %v", groups, g)
		}
	}
}

func TestOIDCGroupClaimLimits(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true})
	ctx := context.Background()
	many := make([]string, 257)
	for i := range many {
		many[i] = "g" + strings.Repeat("x", i%5) + string(rune('a'+i%26))
	}
	_, err := env.logins.Login(ctx, ident("sub-1", "alice", many...))
	wantRefused(t, err, "more than the 256")
	_, err = env.logins.Login(ctx, ident("sub-1", "alice", "has space"))
	wantRefused(t, err, "unusable")
	// With group sync off the claim is ignored altogether.
	off := newOIDCEnv(t, OIDCRules{CreateUsers: true})
	u, err := off.logins.Login(ctx, ident("sub-1", "alice", "has space"))
	if err != nil {
		t.Fatal(err)
	}
	if g := off.groupsOf(t, u.ID); len(g) != 0 {
		t.Errorf("groups stored with sync off: %v", g)
	}
}

func TestPasswordlessUserCannotLogin(t *testing.T) {
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true})
	ctx := context.Background()
	if _, err := env.logins.Login(ctx, ident("sub-1", "alice")); err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{"", NoPasswordHash, "correct horse battery"} {
		if _, err := env.users.Authenticate(ctx, "alice", pw); !errors.Is(err, ErrForbidden) {
			t.Errorf("password %q: %v", pw, err)
		}
	}
}

func TestNormalizeOIDCUsername(t *testing.T) {
	for in, want := range map[string]string{
		"Alice.Smith": "alice-smith", "bob_jones": "bob-jones", " Carol ": "carol", "": "",
	} {
		if got := NormalizeOIDCUsername(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
