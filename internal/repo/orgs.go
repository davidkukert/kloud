package repo

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/davidkukert/kloud/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrOrgHasBuckets         = errors.New("organization still owns buckets")
	ErrLastOrgOwner          = errors.New("organization must keep at least one owner")
	ErrPersonalOrgProtected  = errors.New("personal organization cannot be deleted")
	ErrInviteEmailMismatch   = errors.New("invite email does not match authenticated user email")
	ErrPrimaryOwnerProtected = errors.New("primary organization owner cannot be removed or demoted before transferring ownership")
	ErrNotPrimaryOwner       = errors.New("only the primary organization owner can transfer ownership")
	ErrTargetNotOrgMember    = errors.New("new owner must be an existing member of the organization")
	ErrTargetUserInactive    = errors.New("new owner account is inactive")
	ErrSameOrgOwner          = errors.New("user is already the primary owner of the organization")

	orgSlugCleanRe = regexp.MustCompile(`[^a-z0-9-]+`)
	orgSlugTrimRe  = regexp.MustCompile(`-+`)
)

// OrgRepo manages personal and team organizations, RBAC memberships, and invitations.
type OrgRepo struct {
	pool *pgxpool.Pool
}

func NewOrgRepo(pool *pgxpool.Pool) *OrgRepo {
	return &OrgRepo{pool: pool}
}

func SlugifyOrg(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = orgSlugCleanRe.ReplaceAllString(s, "-")
	s = orgSlugTrimRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		s = "org"
	}
	if len(s) > 48 {
		s = strings.Trim(s[:48], "-")
	}
	return s
}

func (r *OrgRepo) EnsurePersonalOrg(ctx context.Context, user *model.User) (*model.Organization, error) {
	if user == nil || user.ID == uuid.Nil {
		return nil, ErrNotFound
	}
	slug := fmt.Sprintf("%s-%s", SlugifyOrg(user.Username), user.ID.String()[:6])
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		INSERT INTO organizations (id, name, slug, is_personal, owner_user_id)
		VALUES ($1, $2, $3, true, $1)
		ON CONFLICT (id) DO NOTHING
	`, user.ID, user.Username, slug); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO organization_members (org_id, user_id, role)
		VALUES ($1, $1, 'owner')
		ON CONFLICT (org_id, user_id) DO NOTHING
	`, user.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return r.GetOrgByID(ctx, user.ID)
}

func (r *OrgRepo) CreateOrg(ctx context.Context, org *model.Organization) error {
	if org.ID == uuid.Nil {
		org.ID = uuid.New()
	}
	if org.Slug == "" {
		org.Slug = SlugifyOrg(org.Name)
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		INSERT INTO organizations (id, name, slug, is_personal, owner_user_id, quota_bytes)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at, updated_at
	`, org.ID, org.Name, org.Slug, org.IsPersonal, org.OwnerUserID, org.QuotaBytes).Scan(&org.CreatedAt, &org.UpdatedAt)
	if isUniqueViolation(err) {
		return ErrAlreadyExists
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO organization_members (org_id, user_id, role)
		VALUES ($1, $2, 'owner')
		ON CONFLICT (org_id, user_id) DO NOTHING
	`, org.ID, org.OwnerUserID); err != nil {
		return err
	}
	org.Role = model.OrgRoleOwner
	org.MemberCount = 1
	return tx.Commit(ctx)
}

const orgSelectBase = `
	SELECT o.id, o.name, o.slug, o.is_personal, o.owner_user_id, o.quota_bytes,
	       COALESCE((SELECT COUNT(*) FROM organization_members m WHERE m.org_id = o.id), 0),
	       COALESCE((SELECT COUNT(*) FROM buckets b WHERE b.org_id = o.id), 0),
	       COALESCE((SELECT SUM(obj.size) FROM objects obj JOIN buckets b ON b.id = obj.bucket_id WHERE b.org_id = o.id AND obj.is_delete_marker = false), 0),
	       o.created_at, o.updated_at
	FROM organizations o
`

func scanOrg(row rowScanner) (*model.Organization, error) {
	var o model.Organization
	err := row.Scan(
		&o.ID, &o.Name, &o.Slug, &o.IsPersonal, &o.OwnerUserID, &o.QuotaBytes,
		&o.MemberCount, &o.BucketCount, &o.UsedBytes, &o.CreatedAt, &o.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

func (r *OrgRepo) GetOrgByID(ctx context.Context, id uuid.UUID) (*model.Organization, error) {
	return scanOrg(r.pool.QueryRow(ctx, orgSelectBase+` WHERE o.id = $1`, id))
}

func (r *OrgRepo) GetOrgBySlug(ctx context.Context, slug string) (*model.Organization, error) {
	return scanOrg(r.pool.QueryRow(ctx, orgSelectBase+` WHERE lower(o.slug) = lower($1)`, strings.TrimSpace(slug)))
}

func (r *OrgRepo) ListOrgsForUser(ctx context.Context, userID uuid.UUID) ([]model.Organization, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT o.id, o.name, o.slug, o.is_personal, o.owner_user_id, o.quota_bytes, m.role,
		       COALESCE((SELECT COUNT(*) FROM organization_members mm WHERE mm.org_id = o.id), 0),
		       COALESCE((SELECT COUNT(*) FROM buckets b WHERE b.org_id = o.id), 0),
		       COALESCE((SELECT SUM(obj.size) FROM objects obj JOIN buckets b ON b.id = obj.bucket_id WHERE b.org_id = o.id AND obj.is_delete_marker = false), 0),
		       o.created_at, o.updated_at
		FROM organizations o
		JOIN organization_members m ON m.org_id = o.id
		WHERE m.user_id = $1
		ORDER BY o.is_personal DESC, lower(o.name) ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.Organization, 0)
	for rows.Next() {
		var o model.Organization
		if err := rows.Scan(
			&o.ID, &o.Name, &o.Slug, &o.IsPersonal, &o.OwnerUserID, &o.QuotaBytes, &o.Role,
			&o.MemberCount, &o.BucketCount, &o.UsedBytes, &o.CreatedAt, &o.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (r *OrgRepo) ListAllOrgs(ctx context.Context) ([]model.Organization, error) {
	rows, err := r.pool.Query(ctx, orgSelectBase+` ORDER BY o.is_personal DESC, lower(o.name) ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.Organization, 0)
	for rows.Next() {
		o, err := scanOrg(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

func (r *OrgRepo) UpdateOrg(ctx context.Context, id uuid.UUID, name string, quotaBytes *int64) (*model.Organization, error) {
	cur, err := r.GetOrgByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(name) != "" {
		cur.Name = strings.TrimSpace(name)
	}
	if quotaBytes != nil && *quotaBytes >= 0 {
		cur.QuotaBytes = *quotaBytes
	}
	err = r.pool.QueryRow(ctx, `
		UPDATE organizations SET name = $2, quota_bytes = $3, updated_at = NOW()
		WHERE id = $1
		RETURNING updated_at
	`, id, cur.Name, cur.QuotaBytes).Scan(&cur.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return cur, nil
}

func (r *OrgRepo) DeleteOrg(ctx context.Context, id uuid.UUID) error {
	var isPersonal bool
	if err := r.pool.QueryRow(ctx, `SELECT is_personal FROM organizations WHERE id = $1`, id).Scan(&isPersonal); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if isPersonal {
		return ErrPersonalOrgProtected
	}
	tag, err := r.pool.Exec(ctx, `DELETE FROM organizations WHERE id = $1`, id)
	if isForeignKeyViolation(err) {
		return ErrOrgHasBuckets
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *OrgRepo) GetMemberRole(ctx context.Context, orgID, userID uuid.UUID) (string, error) {
	var role string
	err := r.pool.QueryRow(ctx, `
		SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2
	`, orgID, userID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return role, err
}

func (r *OrgRepo) ListMembers(ctx context.Context, orgID uuid.UUID) ([]model.OrganizationMember, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT m.org_id, m.user_id, u.username, u.email, m.role, u.is_active, m.joined_at
		FROM organization_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1
		ORDER BY CASE m.role
			WHEN 'owner' THEN 1
			WHEN 'admin' THEN 2
			WHEN 'developer' THEN 3
			WHEN 'billing' THEN 4
			ELSE 5
		END, lower(u.username) ASC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.OrganizationMember, 0)
	for rows.Next() {
		var m model.OrganizationMember
		if err := rows.Scan(&m.OrgID, &m.UserID, &m.Username, &m.Email, &m.Role, &m.IsActive, &m.JoinedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *OrgRepo) lockTeamOrgForMemberMutation(ctx context.Context, tx pgx.Tx, orgID uuid.UUID) (uuid.UUID, error) {
	var isPersonal bool
	var ownerUserID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT is_personal, owner_user_id FROM organizations WHERE id = $1 FOR UPDATE`, orgID).Scan(&isPersonal, &ownerUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, err
	}
	if isPersonal {
		return uuid.Nil, ErrPersonalOrgProtected
	}
	return ownerUserID, nil
}

func (r *OrgRepo) UpsertMember(ctx context.Context, orgID, userID uuid.UUID, role string) error {
	if !model.ValidOrgRole(role) {
		return ErrInvalidTransition
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ownerUserID, err := r.lockTeamOrgForMemberMutation(ctx, tx, orgID)
	if err != nil {
		return err
	}
	if userID == ownerUserID && role != model.OrgRoleOwner {
		return ErrPrimaryOwnerProtected
	}

	var current string
	err = tx.QueryRow(ctx, `
		SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE
	`, orgID, userID).Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && current == model.OrgRoleOwner && role != model.OrgRoleOwner {
		var ownerCount int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM organization_members WHERE org_id = $1 AND role = 'owner'
		`, orgID).Scan(&ownerCount); err != nil {
			return err
		}
		if ownerCount <= 1 {
			return ErrLastOrgOwner
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO organization_members (org_id, user_id, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role
	`, orgID, userID, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *OrgRepo) UpdateMemberRole(ctx context.Context, orgID, userID uuid.UUID, role string) error {
	if !model.ValidOrgRole(role) {
		return ErrInvalidTransition
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ownerUserID, err := r.lockTeamOrgForMemberMutation(ctx, tx, orgID)
	if err != nil {
		return err
	}
	if userID == ownerUserID && role != model.OrgRoleOwner {
		return ErrPrimaryOwnerProtected
	}

	var current string
	if err := tx.QueryRow(ctx, `
		SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE
	`, orgID, userID).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if current == model.OrgRoleOwner && role != model.OrgRoleOwner {
		var ownerCount int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM organization_members WHERE org_id = $1 AND role = 'owner'
		`, orgID).Scan(&ownerCount); err != nil {
			return err
		}
		if ownerCount <= 1 {
			return ErrLastOrgOwner
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE organization_members SET role = $3 WHERE org_id = $1 AND user_id = $2
	`, orgID, userID, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *OrgRepo) RemoveMember(ctx context.Context, orgID, userID uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ownerUserID, err := r.lockTeamOrgForMemberMutation(ctx, tx, orgID)
	if err != nil {
		return err
	}
	if userID == ownerUserID {
		return ErrPrimaryOwnerProtected
	}

	var current string
	if err := tx.QueryRow(ctx, `
		SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE
	`, orgID, userID).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if current == model.OrgRoleOwner {
		var ownerCount int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM organization_members WHERE org_id = $1 AND role = 'owner'
		`, orgID).Scan(&ownerCount); err != nil {
			return err
		}
		if ownerCount <= 1 {
			return ErrLastOrgOwner
		}
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM organization_members WHERE org_id = $1 AND user_id = $2
	`, orgID, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *OrgRepo) TransferOwnership(ctx context.Context, orgID uuid.UUID, expectedCurrentOwnerID *uuid.UUID, newOwnerID uuid.UUID, previousOwnerRole string) (*model.OrgOwnershipTransferResult, error) {
	previousOwnerRole = strings.ToLower(strings.TrimSpace(previousOwnerRole))
	if previousOwnerRole == "" {
		previousOwnerRole = model.OrgRoleAdmin
	}
	if !model.ValidOrgRole(previousOwnerRole) {
		return nil, ErrInvalidTransition
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var isPersonal bool
	var oldOwnerID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT is_personal, owner_user_id FROM organizations WHERE id = $1 FOR UPDATE`, orgID).Scan(&isPersonal, &oldOwnerID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if isPersonal {
		return nil, ErrPersonalOrgProtected
	}
	if expectedCurrentOwnerID != nil {
		if oldOwnerID != *expectedCurrentOwnerID {
			return nil, ErrNotPrimaryOwner
		}
		var callerRole string
		if err := tx.QueryRow(ctx, `SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, orgID, *expectedCurrentOwnerID).Scan(&callerRole); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrNotPrimaryOwner
			}
			return nil, err
		}
		if callerRole != model.OrgRoleOwner {
			return nil, ErrNotPrimaryOwner
		}
	}
	if oldOwnerID == newOwnerID {
		return nil, ErrSameOrgOwner
	}

	var isActive bool
	if err := tx.QueryRow(ctx, `SELECT is_active FROM users WHERE id = $1 FOR KEY SHARE`, newOwnerID).Scan(&isActive); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if !isActive {
		return nil, ErrTargetUserInactive
	}

	var targetRole string
	if err := tx.QueryRow(ctx, `SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, orgID, newOwnerID).Scan(&targetRole); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTargetNotOrgMember
		}
		return nil, err
	}

	if _, err := tx.Exec(ctx, `UPDATE organizations SET owner_user_id = $2, updated_at = NOW() WHERE id = $1`, orgID, newOwnerID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE organization_members SET role = 'owner' WHERE org_id = $1 AND user_id = $2`, orgID, newOwnerID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE organization_members SET role = $3 WHERE org_id = $1 AND user_id = $2`, orgID, oldOwnerID, previousOwnerRole); err != nil {
		return nil, err
	}
	bucketsTag, err := tx.Exec(ctx, `UPDATE buckets SET owner_id = $2 WHERE org_id = $1`, orgID, newOwnerID)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE billing_accounts SET user_id = $2, updated_at = NOW() WHERE org_id = $1`, orgID, newOwnerID); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	updatedOrg, err := r.GetOrgByID(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return &model.OrgOwnershipTransferResult{
		Org:                updatedOrg,
		PreviousOwnerID:    oldOwnerID,
		PreviousOwnerRole:  previousOwnerRole,
		NewOwnerID:         newOwnerID,
		BucketsTransferred: bucketsTag.RowsAffected(),
	}, nil
}

func (r *OrgRepo) CreateInvite(ctx context.Context, inv *model.OrganizationInvite) error {
	if inv.ID == uuid.Nil {
		inv.ID = uuid.New()
	}
	inv.Email = strings.ToLower(strings.TrimSpace(inv.Email))
	return r.pool.QueryRow(ctx, `
		INSERT INTO organization_invites (id, org_id, email, role, token_hash, invited_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING created_at
	`, inv.ID, inv.OrgID, inv.Email, inv.Role, inv.TokenHash, inv.InvitedBy, inv.ExpiresAt).Scan(&inv.CreatedAt)
}

func (r *OrgRepo) ListInvitesByOrg(ctx context.Context, orgID uuid.UUID) ([]model.OrganizationInvite, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT i.id, i.org_id, o.name, i.email, i.role, i.token_hash, i.invited_by,
		       COALESCE(u.username, ''), i.expires_at, i.accepted_at, i.created_at
		FROM organization_invites i
		JOIN organizations o ON o.id = i.org_id
		LEFT JOIN users u ON u.id = i.invited_by
		WHERE i.org_id = $1 AND i.accepted_at IS NULL
		ORDER BY i.created_at DESC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.OrganizationInvite, 0)
	for rows.Next() {
		var inv model.OrganizationInvite
		if err := rows.Scan(&inv.ID, &inv.OrgID, &inv.OrgName, &inv.Email, &inv.Role, &inv.TokenHash, &inv.InvitedBy, &inv.Inviter, &inv.ExpiresAt, &inv.AcceptedAt, &inv.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (r *OrgRepo) GetInviteByTokenHash(ctx context.Context, tokenHash string) (*model.OrganizationInvite, error) {
	var inv model.OrganizationInvite
	err := r.pool.QueryRow(ctx, `
		SELECT i.id, i.org_id, o.name, i.email, i.role, i.token_hash, i.invited_by,
		       COALESCE(u.username, ''), i.expires_at, i.accepted_at, i.created_at
		FROM organization_invites i
		JOIN organizations o ON o.id = i.org_id
		LEFT JOIN users u ON u.id = i.invited_by
		WHERE i.token_hash = $1
	`, tokenHash).Scan(&inv.ID, &inv.OrgID, &inv.OrgName, &inv.Email, &inv.Role, &inv.TokenHash, &inv.InvitedBy, &inv.Inviter, &inv.ExpiresAt, &inv.AcceptedAt, &inv.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (r *OrgRepo) AcceptInvite(ctx context.Context, tokenHash string, userID uuid.UUID, userEmail string) (*model.OrganizationInvite, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var inv model.OrganizationInvite
	err = tx.QueryRow(ctx, `
		SELECT id, org_id, email, role, invited_by, expires_at, accepted_at, created_at
		FROM organization_invites
		WHERE token_hash = $1 AND accepted_at IS NULL AND expires_at > NOW()
		FOR UPDATE
	`, tokenHash).Scan(&inv.ID, &inv.OrgID, &inv.Email, &inv.Role, &inv.InvitedBy, &inv.ExpiresAt, &inv.AcceptedAt, &inv.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(inv.Email), strings.TrimSpace(userEmail)) {
		return nil, ErrInviteEmailMismatch
	}
	if err := tx.QueryRow(ctx, `
		UPDATE organization_invites
		SET accepted_at = NOW()
		WHERE id = $1
		RETURNING accepted_at
	`, inv.ID).Scan(&inv.AcceptedAt); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO organization_members (org_id, user_id, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (org_id, user_id) DO UPDATE
		SET role = CASE WHEN organization_members.role = 'owner' THEN 'owner' ELSE EXCLUDED.role END
	`, inv.OrgID, userID, inv.Role); err != nil {
		return nil, err
	}
	_ = tx.QueryRow(ctx, `SELECT name FROM organizations WHERE id = $1`, inv.OrgID).Scan(&inv.OrgName)
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &inv, nil
}

func (r *OrgRepo) DeleteInvite(ctx context.Context, orgID, inviteID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM organization_invites WHERE id = $1 AND org_id = $2`, inviteID, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeletePendingInvitesByOrgAndEmail revokes any unaccepted invites for email in orgID (used on member removal or role changes).
func (r *OrgRepo) DeletePendingInvitesByOrgAndEmail(ctx context.Context, orgID uuid.UUID, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil
	}
	_, err := r.pool.Exec(ctx, `
		DELETE FROM organization_invites
		WHERE org_id = $1 AND lower(email) = $2 AND accepted_at IS NULL
	`, orgID, email)
	return err
}

func (r *OrgRepo) DeleteExpiredInvites(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM organization_invites WHERE expires_at < NOW() OR accepted_at < NOW() - INTERVAL '30 days'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
