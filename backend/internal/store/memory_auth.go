package store

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

type memAuth struct {
	users    map[string]model.User
	rolePerm map[string][]string
	tokens   map[string]model.RefreshToken // by id
}

func (m *Memory) a() *memAuth {
	if m.auth == nil {
		m.auth = &memAuth{users: map[string]model.User{}, rolePerm: map[string][]string{}, tokens: map[string]model.RefreshToken{}}
	}
	return m.auth
}

func copyUser(u model.User) model.User {
	u.Roles = slices.Clone(u.Roles)
	if u.LockedUntil != nil {
		t := *u.LockedUntil
		u.LockedUntil = &t
	}
	if u.LastLoginAt != nil {
		t := *u.LastLoginAt
		u.LastLoginAt = &t
	}
	return u
}

func (m *Memory) CreateUser(_ context.Context, u *model.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.a().users {
		if x.Email == u.Email {
			return ErrConflict
		}
	}
	if _, ok := m.a().users[u.ID]; ok {
		return ErrConflict
	}
	m.a().users[u.ID] = copyUser(*u)
	return nil
}

func (m *Memory) UpdateUser(_ context.Context, u *model.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.a().users[u.ID]
	if !ok {
		return ErrNotFound
	}
	nu := copyUser(*u)
	nu.Roles, nu.Email, nu.CreatedAt = cur.Roles, cur.Email, cur.CreatedAt
	m.a().users[u.ID] = nu
	return nil
}

func (m *Memory) GetUser(_ context.Context, id string) (*model.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.a().users[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := copyUser(u)
	return &c, nil
}

func (m *Memory) GetUserByEmail(_ context.Context, email string) (*model.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.a().users {
		if u.Email == email {
			c := copyUser(u)
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListUsers(_ context.Context) ([]model.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []model.User{}
	for _, u := range m.a().users {
		out = append(out, copyUser(u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) CountUsers(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.a().users), nil
}

func (m *Memory) SetUserRoles(_ context.Context, userID string, roles []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.a().users[userID]
	if !ok {
		return ErrNotFound
	}
	for _, r := range roles {
		if _, ok := m.a().rolePerm[r]; !ok {
			return ErrNotFound
		}
	}
	u.Roles = slices.Clone(roles)
	m.a().users[userID] = u
	return nil
}

func (m *Memory) UserPermissions(_ context.Context, userID string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.a().users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	set := map[string]bool{}
	for _, r := range u.Roles {
		for _, p := range m.a().rolePerm[r] {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func (m *Memory) SeedRBAC(_ context.Context, mapping map[string][]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for r, ps := range mapping {
		m.a().rolePerm[r] = slices.Clone(ps)
	}
	return nil
}

func (m *Memory) CreateRefreshToken(_ context.Context, t *model.RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.a().tokens[t.ID] = *t
	return nil
}

func (m *Memory) GetRefreshTokenByHash(_ context.Context, hash string) (*model.RefreshToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.a().tokens {
		if t.TokenHash == hash {
			c := t
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) RotateRefreshToken(_ context.Context, oldID string, next *model.RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.a().tokens[oldID]
	if !ok {
		return ErrNotFound
	}
	if old.RevokedAt != nil || old.ReplacedBy != "" {
		return ErrConflict
	}
	now := time.Now()
	old.RevokedAt, old.ReplacedBy = &now, next.ID
	m.a().tokens[oldID] = old
	m.a().tokens[next.ID] = *next
	return nil
}

func (m *Memory) RevokeFamily(_ context.Context, familyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, t := range m.a().tokens {
		if t.FamilyID == familyID && t.RevokedAt == nil {
			t.RevokedAt = &now
			m.a().tokens[id] = t
		}
	}
	return nil
}

func (m *Memory) FamilyActive(_ context.Context, familyID string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	for _, t := range m.a().tokens {
		if t.FamilyID == familyID && t.RevokedAt == nil && now.Before(t.ExpiresAt) {
			return true, nil
		}
	}
	return false, nil
}

func (m *Memory) FamilyAuthTime(_ context.Context, familyID string) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var best time.Time
	found := false
	now := time.Now()
	for _, t := range m.a().tokens {
		if t.FamilyID == familyID && t.RevokedAt == nil && now.Before(t.ExpiresAt) {
			at := t.AuthTime
			if at.IsZero() {
				at = t.CreatedAt
			}
			if !found || at.After(best) {
				best, found = at, true
			}
		}
	}
	if !found {
		return time.Time{}, ErrNotFound
	}
	return best, nil
}

func (m *Memory) TouchFamilyAuthTime(_ context.Context, familyID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	now := time.Now()
	for id, t := range m.a().tokens {
		if t.FamilyID == familyID && t.RevokedAt == nil && now.Before(t.ExpiresAt) {
			t.AuthTime = at
			m.a().tokens[id] = t
			n++
		}
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
