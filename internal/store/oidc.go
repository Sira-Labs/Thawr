package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
)

// OIDCIdentity links an external identity, the pair (Issuer, Subject),
// to a local user (spec 017). Names and e-mail addresses never identify
// a user, since the provider lets people change them.
type OIDCIdentity struct {
	Issuer    string
	Subject   string
	UserID    string
	CreatedAt time.Time
	// LastLogin is the last login through this identity; nil before the
	// first one (a link an admin made).
	LastLogin *time.Time
}

// OIDCIdentities accesses the oidc_identities table.
type OIDCIdentities struct {
	q querier
}

// Link stores id. ErrConflict when the pair is linked already or the
// user already has a link for that issuer; ErrNotFound when the user
// does not exist.
func (o *OIDCIdentities) Link(ctx context.Context, id OIDCIdentity) error {
	if id.Issuer == "" || id.Subject == "" || id.UserID == "" {
		return fmt.Errorf("store: oidc link needs issuer, subject and user")
	}
	_, err := o.q.ExecContext(ctx,
		`INSERT INTO oidc_identities (issuer, subject, user_id, created_at, last_login) VALUES (?, ?, ?, ?, ?)`,
		id.Issuer, id.Subject, id.UserID, formatTime(id.CreatedAt), formatTimePtr(id.LastLogin))
	switch {
	case isUniqueViolation(err):
		return fmt.Errorf("oidc identity for user %s at %s: %w", id.UserID, id.Issuer, ErrConflict)
	case isForeignKeyViolation(err):
		return fmt.Errorf("oidc identity for user %s: %w", id.UserID, ErrNotFound)
	case err != nil:
		return fmt.Errorf("store: link oidc identity for user %s: %w", id.UserID, err)
	}
	return nil
}

// Get returns the identity of the pair. ErrNotFound when it is not
// linked.
func (o *OIDCIdentities) Get(ctx context.Context, issuer, subject string) (OIDCIdentity, error) {
	row := o.q.QueryRowContext(ctx,
		`SELECT issuer, subject, user_id, created_at, last_login FROM oidc_identities WHERE issuer = ? AND subject = ?`,
		issuer, subject)
	id, err := scanOIDCIdentity(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OIDCIdentity{}, ErrNotFound
	}
	if err != nil {
		return OIDCIdentity{}, fmt.Errorf("store: get oidc identity at %s: %w", issuer, err)
	}
	return id, nil
}

// ByUser returns the identities linked to a user, ordered by issuer.
func (o *OIDCIdentities) ByUser(ctx context.Context, userID string) ([]OIDCIdentity, error) {
	rows, err := o.q.QueryContext(ctx,
		`SELECT issuer, subject, user_id, created_at, last_login FROM oidc_identities WHERE user_id = ? ORDER BY issuer`,
		userID)
	if err != nil {
		return nil, fmt.Errorf("store: oidc identities of user %s: %w", userID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []OIDCIdentity
	for rows.Next() {
		id, err := scanOIDCIdentity(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan oidc identity of user %s: %w", userID, err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: oidc identities of user %s: %w", userID, err)
	}
	return out, nil
}

// Unlink removes the user's link for issuer. ErrNotFound when there is
// none.
func (o *OIDCIdentities) Unlink(ctx context.Context, userID, issuer string) error {
	res, err := o.q.ExecContext(ctx, `DELETE FROM oidc_identities WHERE user_id = ? AND issuer = ?`, userID, issuer)
	if err != nil {
		return fmt.Errorf("store: unlink oidc identity of user %s: %w", userID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchLogin records a login through the pair at at. ErrNotFound when
// it is not linked.
func (o *OIDCIdentities) TouchLogin(ctx context.Context, issuer, subject string, at time.Time) error {
	res, err := o.q.ExecContext(ctx, `UPDATE oidc_identities SET last_login = ? WHERE issuer = ? AND subject = ?`,
		formatTime(at), issuer, subject)
	if err != nil {
		return fmt.Errorf("store: record oidc login at %s: %w", issuer, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanOIDCIdentity(r rowScanner) (OIDCIdentity, error) {
	var (
		id      OIDCIdentity
		created string
		last    sql.NullString
	)
	if err := r.Scan(&id.Issuer, &id.Subject, &id.UserID, &created, &last); err != nil {
		return OIDCIdentity{}, err
	}
	id.CreatedAt = parseTime(created)
	id.LastLogin = parseTimePtr(last)
	return id, nil
}

// OIDCGroups accesses the oidc_groups table: the provider groups stored
// per user, which oidc:<group> members of a policy group expand to.
type OIDCGroups struct {
	st *Store
}

// Replace makes groups the user's complete stored set and reports
// whether the set changed, so the caller knows to recompile the policy.
// Duplicates in groups count once. It runs in one transaction (the
// caller's when the Store is bound to one), so a failure leaves the
// previous set as it was. ErrNotFound when the user does not exist and
// groups is not empty.
func (g *OIDCGroups) Replace(ctx context.Context, userID string, groups []string) (bool, error) {
	if g.st.tx != nil {
		return g.replace(ctx, userID, groups)
	}
	var changed bool
	err := g.st.InTx(ctx, func(tx *Store) error {
		var err error
		changed, err = tx.OIDCGroups().replace(ctx, userID, groups)
		return err
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

func (g *OIDCGroups) replace(ctx context.Context, userID string, groups []string) (bool, error) {
	q := g.st.q()
	current, err := g.Of(ctx, userID)
	if err != nil {
		return false, err
	}
	want := uniqueSorted(groups)
	if slices.Equal(current, want) {
		return false, nil
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM oidc_groups WHERE user_id = ?`, userID); err != nil {
		return false, fmt.Errorf("store: clear oidc groups of user %s: %w", userID, err)
	}
	for _, name := range want {
		_, err := q.ExecContext(ctx, `INSERT INTO oidc_groups (user_id, name) VALUES (?, ?)`, userID, name)
		if isForeignKeyViolation(err) {
			return false, fmt.Errorf("oidc groups of user %s: %w", userID, ErrNotFound)
		}
		if err != nil {
			return false, fmt.Errorf("store: store oidc group of user %s: %w", userID, err)
		}
	}
	return true, nil
}

// Of returns a user's stored groups, sorted.
func (g *OIDCGroups) Of(ctx context.Context, userID string) ([]string, error) {
	return g.names(ctx, `SELECT name FROM oidc_groups WHERE user_id = ? ORDER BY name`, userID)
}

// Members returns the ids of the users whose stored groups contain
// name, sorted. Whether a user is enabled is the caller's question.
func (g *OIDCGroups) Members(ctx context.Context, name string) ([]string, error) {
	return g.names(ctx, `SELECT user_id FROM oidc_groups WHERE name = ? ORDER BY user_id`, name)
}

func (g *OIDCGroups) names(ctx context.Context, query, arg string) ([]string, error) {
	rows, err := g.st.q().QueryContext(ctx, query, arg)
	if err != nil {
		return nil, fmt.Errorf("store: oidc groups: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("store: scan oidc group: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: oidc groups: %w", err)
	}
	return out, nil
}

func uniqueSorted(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
