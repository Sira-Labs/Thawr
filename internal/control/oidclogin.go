package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sira-labs/thawr/internal/config"
	"github.com/sira-labs/thawr/internal/store"
)

// ExternalIdentity is what an identity provider vouches for after a
// login whose token passed every check (spec 017).
type ExternalIdentity struct {
	// Issuer and Subject identify the person; nothing else does.
	Issuer  string
	Subject string
	// Username is the name a new user gets, before normalisation; empty
	// when the provider sent neither the username claim nor a verified
	// e-mail address.
	Username string
	// Groups are the values of the groups claim, unvalidated.
	Groups []string
}

// IdentityProvider maps a browser login at an external provider to an
// ExternalIdentity (ADR 0006). The server runs and enrols without it;
// only the admin UI's login button uses it.
type IdentityProvider interface {
	// Issuer is the provider's issuer URL, the first half of every
	// identity it returns.
	Issuer() string
	// AuthCodeURL is where the browser is sent to log in. It may fetch
	// the provider's discovery document.
	AuthCodeURL(ctx context.Context, state, nonce, verifier string) (string, error)
	// Exchange redeems the code with the PKCE verifier, verifies the ID
	// token against nonce and returns the identity it carries.
	Exchange(ctx context.Context, code, verifier, nonce string) (ExternalIdentity, error)
}

// ErrIdentityRefused marks a verified identity that may not log in. Its
// message is safe to show the person who tried.
var ErrIdentityRefused = errors.New("login refused")

// AuditUserLink and friends are the audit actions of spec 017.
const (
	AuditUserLink   = "user.link"
	AuditUserUnlink = "user.unlink"
	AuditUserRole   = "user.role"
)

// OIDCRules are the parts of auth.oidc that decide who may log in.
type OIDCRules struct {
	// Issuer is the configured issuer; identities from any other are
	// refused.
	Issuer      string
	CreateUsers bool
	// GroupsClaim is false when group sync is off: groups are then
	// neither stored nor tested.
	GroupsClaim   bool
	AllowedGroups []string
	AdminGroups   []string
}

// OIDCRulesFrom extracts the login rules from a validated config.
func OIDCRulesFrom(o config.OIDC) OIDCRules {
	return OIDCRules{
		Issuer:        o.Issuer,
		CreateUsers:   o.CreateUsers,
		GroupsClaim:   o.GroupsClaim != "",
		AllowedGroups: o.AllowedGroups,
		AdminGroups:   o.AdminGroups,
	}
}

// OIDCLogins maps verified identities to local users: it finds them by
// (issuer, subject), creates new members, applies the group rules and
// stores the groups the policy expands oidc:<group> through.
type OIDCLogins struct {
	store *store.Store
	rules OIDCRules
	now   func() time.Time
	log   *slog.Logger
	audit *Auditor
	// onGroupsChanged runs after a login changed a user's stored groups
	// or role, so the caller can recompile the policy.
	onGroupsChanged func()
}

// NewOIDCLogins builds the mapping service for rules.
func NewOIDCLogins(st *store.Store, rules OIDCRules, now func() time.Time, log *slog.Logger) *OIDCLogins {
	return &OIDCLogins{store: st, rules: rules, now: now, log: log}
}

// WithAuditor records logins, refusals and created users.
func (l *OIDCLogins) WithAuditor(a *Auditor) *OIDCLogins {
	l.audit = a
	return l
}

// OnGroupsChanged sets the function called after a login changed a
// user's stored groups or role.
func (l *OIDCLogins) OnGroupsChanged(fn func()) *OIDCLogins {
	l.onGroupsChanged = fn
	return l
}

// Login returns the local user the identity logs in as. A refusal is
// ErrIdentityRefused with a message for the person; any other error is
// the server's. A refused known identity still gets its stored groups
// cleared and its role applied, so leaving an allowed group takes the
// oidc: access away at the next attempt. Those changes commit in one
// transaction with the login.failed audit entry: if that entry cannot
// be written, nothing changes and the error is returned.
func (l *OIDCLogins) Login(ctx context.Context, id ExternalIdentity) (store.User, error) {
	if id.Subject == "" {
		return store.User{}, l.refuse(ctx, id, "the provider sent no subject")
	}
	if id.Issuer != l.rules.Issuer {
		return store.User{}, l.refuse(ctx, id, "the token comes from another issuer")
	}
	// A claim that fails validation is not stored and counts as no
	// groups, but refuses the login even where no group is required.
	groups, err := l.groups(id)
	invalid := ""
	if err != nil {
		groups, invalid = nil, err.Error()
	}

	var (
		user    store.User
		refusal string
		changed bool
		created bool
	)
	err = l.store.InTx(ctx, func(tx *store.Store) error {
		user, refusal, changed, created, err = l.login(ctx, tx, id, groups, invalid)
		if err != nil || refusal == "" {
			return err
		}
		return l.recordRefusal(ctx, tx, id, refusal)
	})
	if err != nil {
		return store.User{}, err
	}
	if changed && l.onGroupsChanged != nil {
		l.onGroupsChanged()
	}
	if refusal != "" {
		l.log.Warn("oidc login refused", "issuer", id.Issuer, "subject", id.Subject, "reason", refusal)
		return store.User{}, fmt.Errorf("%w: %s", ErrIdentityRefused, refusal)
	}
	l.log.Info("oidc login", "user", user.Name, "issuer", id.Issuer, "created", created)
	return user, nil
}

// login does the work of Login in tx. It returns the refusal reason
// instead of an error when the identity may not log in, so a refused
// known identity's group and role changes still commit.
// A non-empty invalid is the reason the claimed groups were rejected:
// the login is refused with it after the known identity's groups are
// cleared.
func (l *OIDCLogins) login(ctx context.Context, tx *store.Store, id ExternalIdentity, groups []string, invalid string) (store.User, string, bool, bool, error) {
	allowed := invalid == "" && l.allowed(groups)
	notAllowed := "you are not in a group allowed to log in"
	if invalid != "" {
		notAllowed = invalid
	}
	link, err := tx.OIDCIdentities().Get(ctx, id.Issuer, id.Subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if !allowed {
			return store.User{}, notAllowed, false, false, nil
		}
		if !l.rules.CreateUsers {
			return store.User{}, "this identity is not linked to a user; ask an admin to link it", false, false, nil
		}
		user, refusal, err := l.create(ctx, tx, id, groups)
		return user, refusal, refusal == "" && len(groups) > 0, refusal == "", err
	case err != nil:
		return store.User{}, "", false, false, fmt.Errorf("control: oidc lookup: %w", err)
	}

	user, err := tx.Users().GetByID(ctx, link.UserID)
	if err != nil {
		return store.User{}, "", false, false, fmt.Errorf("control: oidc user %s: %w", link.UserID, err)
	}
	if user.Disabled {
		// Stored groups would come back with a later enable; the next
		// accepted login stores them afresh.
		changed := false
		if l.rules.GroupsClaim {
			if changed, err = tx.OIDCGroups().Replace(ctx, user.ID, nil); err != nil {
				return store.User{}, "", false, false, err
			}
		}
		return store.User{}, "this user is disabled", changed, false, nil
	}
	stored := groups
	if !allowed {
		stored = nil
	}
	changed := false
	if l.rules.GroupsClaim {
		if changed, err = tx.OIDCGroups().Replace(ctx, user.ID, stored); err != nil {
			return store.User{}, "", false, false, err
		}
	}
	roleChanged, err := l.applyRole(ctx, tx, &user, groups)
	if err != nil {
		return store.User{}, "", false, false, err
	}
	changed = changed || roleChanged
	if !allowed {
		return store.User{}, notAllowed, changed, false, nil
	}
	if err := tx.OIDCIdentities().TouchLogin(ctx, id.Issuer, id.Subject, l.now()); err != nil {
		return store.User{}, "", false, false, err
	}
	if err := l.audit.Record(ctx, tx, Principal{UserID: user.ID, Name: user.Name, Role: user.Role}, AuditLoginOK, user.Name,
		map[string]string{"method": "oidc", "issuer": id.Issuer}); err != nil {
		return store.User{}, "", false, false, err
	}
	return user, "", changed, false, nil
}

// create makes and links a new user for id. A name that is invalid or
// taken is a refusal: an existing account is never linked by name.
func (l *OIDCLogins) create(ctx context.Context, tx *store.Store, id ExternalIdentity, groups []string) (store.User, string, error) {
	name := NormalizeOIDCUsername(id.Username)
	if name == "" {
		return store.User{}, "the provider sent no usable user name", nil
	}
	if !validLabel(name) {
		return store.User{}, fmt.Sprintf("the user name %q is not valid here (1-63 lowercase letters, digits or hyphens)", name), nil
	}
	if _, err := tx.Users().GetByName(ctx, name); err == nil {
		return store.User{}, fmt.Sprintf("a local user named %s exists; an admin can link it", name), nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.User{}, "", fmt.Errorf("control: oidc name %s: %w", name, err)
	}
	newID, err := newID()
	if err != nil {
		return store.User{}, "", err
	}
	role := store.RoleMember
	if l.isAdmin(groups) {
		role = store.RoleAdmin
	}
	user := store.User{ID: newID, Name: name, Role: role, PasswordHash: NoPasswordHash, CreatedAt: l.now()}
	if err := tx.Users().Create(ctx, user); err != nil {
		return store.User{}, "", err
	}
	now := l.now()
	if err := tx.OIDCIdentities().Link(ctx, store.OIDCIdentity{Issuer: id.Issuer, Subject: id.Subject, UserID: user.ID, CreatedAt: now, LastLogin: &now}); err != nil {
		return store.User{}, "", err
	}
	if l.rules.GroupsClaim {
		if _, err := tx.OIDCGroups().Replace(ctx, user.ID, groups); err != nil {
			return store.User{}, "", err
		}
	}
	by := Principal{UserID: user.ID, Name: user.Name, Role: user.Role}
	if err := l.audit.Record(ctx, tx, by, AuditUserCreate, user.ID, map[string]string{"name": name, "role": role, "method": "oidc"}); err != nil {
		return store.User{}, "", err
	}
	if err := l.audit.Record(ctx, tx, by, AuditLoginOK, user.Name, map[string]string{"method": "oidc", "issuer": id.Issuer}); err != nil {
		return store.User{}, "", err
	}
	return user, "", nil
}

// applyRole sets the role from AdminGroups when they are configured. The
// last enabled admin is never demoted by a login.
func (l *OIDCLogins) applyRole(ctx context.Context, tx *store.Store, user *store.User, groups []string) (bool, error) {
	if len(l.rules.AdminGroups) == 0 {
		return false, nil
	}
	want := store.RoleMember
	if l.isAdmin(groups) {
		want = store.RoleAdmin
	}
	if want == user.Role {
		return false, nil
	}
	if user.Role == store.RoleAdmin {
		n, err := tx.Users().CountEnabledAdmins(ctx)
		if err != nil {
			return false, err
		}
		if n <= 1 {
			l.log.Warn("oidc login would demote the last admin; keeping the role", "user", user.Name)
			return false, nil
		}
	}
	if err := tx.Users().SetRole(ctx, user.ID, want); err != nil {
		return false, err
	}
	if err := l.audit.Record(ctx, tx, Principal{Name: "oidc", Role: RoleAnonymous}, AuditUserRole, user.ID,
		map[string]string{"name": user.Name, "role": want, "method": "oidc"}); err != nil {
		return false, err
	}
	user.Role = want
	return true, nil
}

// groups validates the claimed groups when group sync is on.
func (l *OIDCLogins) groups(id ExternalIdentity) ([]string, error) {
	if !l.rules.GroupsClaim {
		return nil, nil
	}
	if len(id.Groups) > config.MaxOIDCGroups {
		return nil, fmt.Errorf("the provider sent %d groups, more than the %d kept", len(id.Groups), config.MaxOIDCGroups)
	}
	for _, g := range id.Groups {
		if err := config.ValidOIDCGroup(g); err != nil {
			return nil, fmt.Errorf("the provider sent an unusable %w", err)
		}
	}
	return id.Groups, nil
}

func (l *OIDCLogins) allowed(groups []string) bool {
	return len(l.rules.AllowedGroups) == 0 || intersects(groups, l.rules.AllowedGroups)
}

func (l *OIDCLogins) isAdmin(groups []string) bool {
	return len(l.rules.AdminGroups) > 0 && intersects(groups, l.rules.AdminGroups)
}

// refuse logs and audits a refusal that changed nothing and returns it
// as ErrIdentityRefused. A failed audit write is logged: there is no
// change to undo, and the refusal stands.
func (l *OIDCLogins) refuse(ctx context.Context, id ExternalIdentity, reason string) error {
	l.log.Warn("oidc login refused", "issuer", id.Issuer, "subject", id.Subject, "reason", reason)
	if err := l.recordRefusal(ctx, l.store, id, reason); err != nil {
		l.log.Error("audit oidc refusal", "err", err)
	}
	return fmt.Errorf("%w: %s", ErrIdentityRefused, reason)
}

// recordRefusal writes the login.failed audit entry through st.
func (l *OIDCLogins) recordRefusal(ctx context.Context, st *store.Store, id ExternalIdentity, reason string) error {
	return l.audit.Record(ctx, st, anonymousPrincipal("oidc:"+id.Subject), AuditLoginFailed, id.Subject,
		map[string]string{"method": "oidc", "issuer": id.Issuer, "reason": reason})
}

// NormalizeOIDCUsername applies the documented rule of spec 017: lower
// case, with "." and "_" turned into "-". Whether the result is a valid
// user name is the caller's check.
func NormalizeOIDCUsername(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.NewReplacer(".", "-", "_", "-").Replace(s)
}

func intersects(a, b []string) bool {
	set := make(map[string]bool, len(b))
	for _, s := range b {
		set[s] = true
	}
	for _, s := range a {
		if set[s] {
			return true
		}
	}
	return false
}
