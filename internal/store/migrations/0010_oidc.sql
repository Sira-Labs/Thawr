-- Schema version 10: admin UI login through an OIDC provider (spec 017).
-- oidc_identities links an external (issuer, subject) pair to a local
-- user, one link per issuer and user. oidc_groups holds the groups the
-- provider named at the user's last login whose token passed every
-- check; the policy expands oidc:<group> through it.
CREATE TABLE oidc_identities (
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_login TEXT,
    PRIMARY KEY (issuer, subject),
    UNIQUE (user_id, issuer)
);

CREATE TABLE oidc_groups (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name    TEXT NOT NULL,
    PRIMARY KEY (user_id, name)
);

CREATE INDEX oidc_groups_name ON oidc_groups(name);
