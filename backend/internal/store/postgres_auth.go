package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

const userCols = `id,email,name,password_hash,disabled,failed_logins,locked_until,last_login_at,created_at`

func (p *Postgres) scanUser(ctx context.Context, row pgx.Row) (*model.User, error) {
	var u model.User
	if err := row.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Disabled, &u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt); err != nil {
		return nil, mapErr(err)
	}
	rows, err := p.pool.Query(ctx, `SELECT role FROM user_roles WHERE user_id=$1 ORDER BY role`, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	u.Roles = []string{}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		u.Roles = append(u.Roles, r)
	}
	return &u, rows.Err()
}

// CreateUser inserts the user and its roles atomically (same contract as Memory).
func (p *Postgres) CreateUser(ctx context.Context, u *model.User) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (id,email,name,password_hash,disabled,created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
			u.ID, u.Email, u.Name, u.PasswordHash, u.Disabled, u.CreatedAt); err != nil {
			return mapErr(err)
		}
		for _, r := range u.Roles {
			if _, err := tx.Exec(ctx, `INSERT INTO user_roles (user_id, role) VALUES ($1,$2)`, u.ID, r); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

func (p *Postgres) UpdateUser(ctx context.Context, u *model.User) error {
	ct, err := p.pool.Exec(ctx, `UPDATE users SET name=$2,password_hash=$3,disabled=$4,failed_logins=$5,locked_until=$6,last_login_at=$7 WHERE id=$1`,
		u.ID, u.Name, u.PasswordHash, u.Disabled, u.FailedLogins, u.LockedUntil, u.LastLoginAt)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) GetUser(ctx context.Context, id string) (*model.User, error) {
	return p.scanUser(ctx, p.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
}

func (p *Postgres) GetUserByEmail(ctx context.Context, email string) (*model.User, error) {
	return p.scanUser(ctx, p.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE email=$1`, email))
}

func (p *Postgres) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := p.pool.Query(ctx, `SELECT id FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := []model.User{}
	for _, id := range ids {
		u, err := p.GetUser(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, nil
}

func (p *Postgres) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

func (p *Postgres) SetUserRoles(ctx context.Context, userID string, roles []string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE user_id=$1`, userID); err != nil {
			return err
		}
		for _, r := range roles {
			if _, err := tx.Exec(ctx, `INSERT INTO user_roles (user_id, role) VALUES ($1,$2)`, userID, r); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

func (p *Postgres) UserPermissions(ctx context.Context, userID string) ([]string, error) {
	rows, err := p.pool.Query(ctx, `SELECT DISTINCT rp.permission FROM user_roles ur JOIN role_permissions rp ON rp.role = ur.role
		WHERE ur.user_id=$1 ORDER BY rp.permission`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *Postgres) SeedRBAC(ctx context.Context, mapping map[string][]string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		for role, perms := range mapping {
			if _, err := tx.Exec(ctx, `INSERT INTO roles (name) VALUES ($1) ON CONFLICT DO NOTHING`, role); err != nil {
				return err
			}
			for _, perm := range perms {
				if _, err := tx.Exec(ctx, `INSERT INTO permissions (name) VALUES ($1) ON CONFLICT DO NOTHING`, perm); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO role_permissions (role, permission) VALUES ($1,$2) ON CONFLICT DO NOTHING`, role, perm); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (p *Postgres) CreateRefreshToken(ctx context.Context, t *model.RefreshToken) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO refresh_tokens (id,user_id,family_id,token_hash,expires_at,created_at,auth_time) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		t.ID, t.UserID, t.FamilyID, t.TokenHash, t.ExpiresAt, t.CreatedAt, authTimeOr(t))
	return mapErr(err)
}

func (p *Postgres) GetRefreshTokenByHash(ctx context.Context, hash string) (*model.RefreshToken, error) {
	var t model.RefreshToken
	err := p.pool.QueryRow(ctx, `SELECT id,user_id,family_id,token_hash,expires_at,created_at,revoked_at,replaced_by,auth_time FROM refresh_tokens WHERE token_hash=$1`, hash).
		Scan(&t.ID, &t.UserID, &t.FamilyID, &t.TokenHash, &t.ExpiresAt, &t.CreatedAt, &t.RevokedAt, &t.ReplacedBy, &t.AuthTime)
	if err != nil {
		return nil, mapErr(err)
	}
	return &t, nil
}

func (p *Postgres) RotateRefreshToken(ctx context.Context, oldID string, next *model.RefreshToken) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=now(), replaced_by=$2 WHERE id=$1 AND revoked_at IS NULL AND replaced_by=''`, oldID, next.ID)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return ErrConflict
		}
		_, err = tx.Exec(ctx, `INSERT INTO refresh_tokens (id,user_id,family_id,token_hash,expires_at,created_at,auth_time) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			next.ID, next.UserID, next.FamilyID, next.TokenHash, next.ExpiresAt, next.CreatedAt, authTimeOr(next))
		return mapErr(err)
	})
}

func (p *Postgres) RevokeFamily(ctx context.Context, familyID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=now() WHERE family_id=$1 AND revoked_at IS NULL`, familyID)
	return err
}

func (p *Postgres) FamilyActive(ctx context.Context, familyID string) (bool, error) {
	var ok bool
	err := p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE family_id=$1 AND revoked_at IS NULL AND expires_at > $2)`, familyID, time.Now()).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

func authTimeOr(t *model.RefreshToken) time.Time {
	if t.AuthTime.IsZero() {
		return t.CreatedAt
	}
	return t.AuthTime
}

func (p *Postgres) FamilyAuthTime(ctx context.Context, familyID string) (time.Time, error) {
	var at *time.Time
	err := p.pool.QueryRow(ctx, `SELECT max(auth_time) FROM refresh_tokens WHERE family_id=$1 AND revoked_at IS NULL AND expires_at > $2`, familyID, time.Now()).Scan(&at)
	if err != nil {
		return time.Time{}, mapErr(err)
	}
	if at == nil {
		return time.Time{}, ErrNotFound
	}
	return *at, nil
}

func (p *Postgres) TouchFamilyAuthTime(ctx context.Context, familyID string, t time.Time) error {
	ct, err := p.pool.Exec(ctx, `UPDATE refresh_tokens SET auth_time=$2 WHERE family_id=$1 AND revoked_at IS NULL AND expires_at > now()`, familyID, t)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
