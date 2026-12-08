package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// Postgres is the production Store backed by pgx. All queries are
// parameterised; no SQL is built from user input.
type Postgres struct{ pool *pgxpool.Pool }

// NewPostgres connects, pings and runs migrations.
func NewPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	// Bounded startup wait: retry for up to 30s, then fail loudly instead of
	// hanging silently on an unreachable database.
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		err = pool.Ping(pctx)
		if err == nil || pctx.Err() != nil {
			break
		}
		select {
		case <-pctx.Done():
		case <-time.After(time.Second):
		}
	}
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres (30s): %w", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool: pool}, nil
}

func mapErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrConflict
	}
	return err
}

func js(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// jsObject encodes a map, storing {} rather than JSON null for a nil map.
func jsObject(m map[string]any) []byte {
	if m == nil {
		return []byte("{}")
	}
	return js(m)
}

func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }
func (p *Postgres) Close()                         { p.pool.Close() }

// ---- workflows ----

func (p *Postgres) CreateWorkflow(ctx context.Context, w *model.Workflow) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO workflows (id,name,description,template,definition,signature,signing_key_id,enabled,created_at,updated_at,owner_id,published_at,published_by,publication)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, w.ID, w.Name, w.Description, w.Template, js(w.Definition), w.Signature, w.SigningKeyID, w.Enabled, w.CreatedAt, w.UpdatedAt, w.OwnerID, w.PublishedAt, w.PublishedBy, pubJSON(w.Publication))
	return mapErr(err)
}

func (p *Postgres) UpdateWorkflow(ctx context.Context, w *model.Workflow) error {
	ct, err := p.pool.Exec(ctx, `UPDATE workflows SET name=$2,description=$3,definition=$4,signature=$5,signing_key_id=$6,enabled=$7,updated_at=$8,published_at=$9,published_by=$10,publication=$11 WHERE id=$1`,
		w.ID, w.Name, w.Description, js(w.Definition), w.Signature, w.SigningKeyID, w.Enabled, w.UpdatedAt, w.PublishedAt, w.PublishedBy, pubJSON(w.Publication))
	if err != nil {
		return mapErr(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const wfCols = `id,name,description,template,definition,signature,signing_key_id,enabled,created_at,updated_at,owner_id,published_at,published_by,publication`

func pubJSON(p *model.Publication) any {
	if p == nil {
		return nil
	}
	return js(p)
}

func scanWorkflow(row pgx.Row) (*model.Workflow, error) {
	var w model.Workflow
	var def, pub []byte
	if err := row.Scan(&w.ID, &w.Name, &w.Description, &w.Template, &def, &w.Signature, &w.SigningKeyID, &w.Enabled, &w.CreatedAt, &w.UpdatedAt, &w.OwnerID, &w.PublishedAt, &w.PublishedBy, &pub); err != nil {
		return nil, mapErr(err)
	}
	if len(pub) > 0 && string(pub) != "null" {
		w.Publication = &model.Publication{}
		if err := json.Unmarshal(pub, w.Publication); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal(def, &w.Definition); err != nil {
		return nil, err
	}
	return &w, nil
}

func (p *Postgres) GetWorkflow(ctx context.Context, id string) (*model.Workflow, error) {
	return scanWorkflow(p.pool.QueryRow(ctx, `SELECT `+wfCols+` FROM workflows WHERE id=$1`, id))
}

func (p *Postgres) ListWorkflows(ctx context.Context) ([]model.Workflow, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+wfCols+` FROM workflows ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Workflow{}
	for rows.Next() {
		w, err := scanWorkflow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteWorkflow(ctx context.Context, id string) error {
	ct, err := p.pool.Exec(ctx, `DELETE FROM workflows WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- runs ----

func (p *Postgres) CreateRun(ctx context.Context, r *model.Run) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO runs (id,workflow_id,status,input,steps,error,meta,created_at,updated_at,started_by,seal)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, r.ID, r.WorkflowID, r.Status, js(r.Input), js(r.Steps), r.Error, js(r.Meta), r.CreatedAt, r.UpdatedAt, r.StartedBy, r.Seal)
	return mapErr(err)
}

func (p *Postgres) UpdateRun(ctx context.Context, r *model.Run) error {
	ct, err := p.pool.Exec(ctx, `UPDATE runs SET status=$2,steps=$3,error=$4,meta=$5,updated_at=$6,seal=$7 WHERE id=$1`,
		r.ID, r.Status, js(r.Steps), r.Error, js(r.Meta), r.UpdatedAt, r.Seal)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const runCols = `id,workflow_id,status,input,steps,error,meta,created_at,updated_at,started_by,seal`

func scanRun(row pgx.Row) (*model.Run, error) {
	var r model.Run
	var input, steps, meta []byte
	if err := row.Scan(&r.ID, &r.WorkflowID, &r.Status, &input, &steps, &r.Error, &meta, &r.CreatedAt, &r.UpdatedAt, &r.StartedBy, &r.Seal); err != nil {
		return nil, mapErr(err)
	}
	_ = json.Unmarshal(input, &r.Input)
	_ = json.Unmarshal(steps, &r.Steps)
	_ = json.Unmarshal(meta, &r.Meta)
	return &r, nil
}

func (p *Postgres) GetRun(ctx context.Context, id string) (*model.Run, error) {
	return scanRun(p.pool.QueryRow(ctx, `SELECT `+runCols+` FROM runs WHERE id=$1`, id))
}

func (p *Postgres) ListRuns(ctx context.Context, workflowID string, limit int) ([]model.Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx, `SELECT `+runCols+` FROM runs WHERE ($1='' OR workflow_id=$1) ORDER BY created_at DESC LIMIT $2`, workflowID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// ---- logs ----

func (p *Postgres) AppendLog(ctx context.Context, e *model.LogEntry) error {
	return p.pool.QueryRow(ctx, `INSERT INTO run_logs (run_id,node_id,level,message,fields,ts) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		e.RunID, e.NodeID, e.Level, e.Message, js(e.Fields), e.Time).Scan(&e.ID)
}

func (p *Postgres) ListLogs(ctx context.Context, runID string, afterID int64, limit int) ([]model.LogEntry, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	rows, err := p.pool.Query(ctx, `SELECT id,run_id,node_id,level,message,fields,ts FROM run_logs WHERE run_id=$1 AND id>$2 ORDER BY id LIMIT $3`, runID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.LogEntry{}
	for rows.Next() {
		var e model.LogEntry
		var f []byte
		if err := rows.Scan(&e.ID, &e.RunID, &e.NodeID, &e.Level, &e.Message, &f, &e.Time); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(f, &e.Fields)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- approvals ----

func (p *Postgres) CreateApproval(ctx context.Context, a *model.Approval) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO approvals (id,run_id,node_id,title,summary,context,status,created_at,seal) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		a.ID, a.RunID, a.NodeID, a.Title, a.Summary, js(a.Context), a.Status, a.CreatedAt, a.Seal)
	return mapErr(err)
}

func (p *Postgres) UpdateApproval(ctx context.Context, a *model.Approval) error {
	ct, err := p.pool.Exec(ctx, `UPDATE approvals SET status=$2,decided_by=$3,comment=$4,decided_at=$5,seal=$6 WHERE id=$1 AND status='pending'`,
		a.ID, a.Status, a.DecidedBy, a.Comment, a.DecidedAt, a.Seal)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const apCols = `id,run_id,node_id,title,summary,context,status,decided_by,comment,created_at,decided_at,seal`

func scanApproval(row pgx.Row) (*model.Approval, error) {
	var a model.Approval
	var c []byte
	if err := row.Scan(&a.ID, &a.RunID, &a.NodeID, &a.Title, &a.Summary, &c, &a.Status, &a.DecidedBy, &a.Comment, &a.CreatedAt, &a.DecidedAt, &a.Seal); err != nil {
		return nil, mapErr(err)
	}
	_ = json.Unmarshal(c, &a.Context)
	return &a, nil
}

func (p *Postgres) GetApproval(ctx context.Context, id string) (*model.Approval, error) {
	return scanApproval(p.pool.QueryRow(ctx, `SELECT `+apCols+` FROM approvals WHERE id=$1`, id))
}

func (p *Postgres) ListApprovals(ctx context.Context, status model.ApprovalStatus) ([]model.Approval, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+apCols+` FROM approvals WHERE ($1='' OR status=$1) ORDER BY created_at DESC LIMIT 200`, string(status))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// ---- providers ----

func (p *Postgres) CreateProvider(ctx context.Context, pr *model.Provider) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO providers (id,name,kind,base_url,default_model,key_hint,options,encrypted_key,created_at,updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, pr.ID, pr.Name, pr.Kind, pr.BaseURL, pr.DefaultModel, pr.KeyHint, jsObject(pr.Options), pr.EncryptedKey, pr.CreatedAt, pr.UpdatedAt)
	return mapErr(err)
}

func (p *Postgres) GetProvider(ctx context.Context, id string) (*model.Provider, error) {
	var pr model.Provider
	var opts []byte
	err := p.pool.QueryRow(ctx, `SELECT id,name,kind,base_url,default_model,key_hint,options,encrypted_key,created_at,updated_at FROM providers WHERE id=$1`, id).
		Scan(&pr.ID, &pr.Name, &pr.Kind, &pr.BaseURL, &pr.DefaultModel, &pr.KeyHint, &opts, &pr.EncryptedKey, &pr.CreatedAt, &pr.UpdatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	_ = json.Unmarshal(opts, &pr.Options)
	return &pr, nil
}

func (p *Postgres) ListProviders(ctx context.Context) ([]model.Provider, error) {
	// encrypted_key is deliberately not selected.
	rows, err := p.pool.Query(ctx, `SELECT id,name,kind,base_url,default_model,key_hint,options,created_at,updated_at FROM providers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Provider{}
	for rows.Next() {
		var pr model.Provider
		var opts []byte
		if err := rows.Scan(&pr.ID, &pr.Name, &pr.Kind, &pr.BaseURL, &pr.DefaultModel, &pr.KeyHint, &opts, &pr.CreatedAt, &pr.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(opts, &pr.Options)
		out = append(out, pr)
	}
	return out, rows.Err()
}

func (p *Postgres) SetProviderOption(ctx context.Context, id, key string, value any) error {
	// Rows created with nil Options hold JSON null; null || object would yield an array.
	ct, err := p.pool.Exec(ctx, `UPDATE providers SET options = (CASE WHEN jsonb_typeof(options) = 'object' THEN options ELSE '{}'::jsonb END)
		|| jsonb_build_object($2::text, $3::jsonb), updated_at = now() WHERE id=$1`,
		id, key, js(value))
	if err != nil {
		return mapErr(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) SwapProviderKey(ctx context.Context, id, old, new string) error {
	ct, err := p.pool.Exec(ctx, `UPDATE providers SET encrypted_key=$3, updated_at=now() WHERE id=$1 AND encrypted_key=$2`, id, old, new)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) DeleteProvider(ctx context.Context, id string) error {
	ct, err := p.pool.Exec(ctx, `DELETE FROM providers WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- dedupe + cursors ----

func (p *Postgres) ClaimIssue(ctx context.Context, key, runID string) (bool, error) {
	ct, err := p.pool.Exec(ctx, `INSERT INTO claimed_issues (issue_key, run_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, key, runID)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

func (p *Postgres) GetCursor(ctx context.Context, name string) (string, error) {
	var v string
	err := p.pool.QueryRow(ctx, `SELECT value FROM cursors WHERE name=$1`, name).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (p *Postgres) SetCursor(ctx context.Context, name, value string) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO cursors (name,value,updated_at) VALUES ($1,$2,now())
		ON CONFLICT (name) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, name, value)
	return err
}

func (p *Postgres) Stats(ctx context.Context) (*model.Stats, error) {
	s := &model.Stats{RunsByStatus: map[string]int{}}
	if err := p.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM workflows),
		(SELECT count(*) FROM runs),
		(SELECT count(*) FROM approvals WHERE status='pending'),
		(SELECT count(*) FROM providers)`).Scan(&s.Workflows, &s.Runs, &s.PendingApprovals, &s.Providers); err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(ctx, `SELECT status, count(*) FROM runs GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		s.RunsByStatus[st] = n
	}
	return s, rows.Err()
}

// ---- audit ----

func (p *Postgres) AppendAudit(ctx context.Context, a *model.AuditEntry) error {
	return p.pool.QueryRow(ctx, `INSERT INTO audit_log (ts,actor_kind,actor_id,action,resource,run_id,details) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		a.Time, a.ActorKind, a.ActorID, a.Action, a.Resource, a.RunID, js(a.Details)).Scan(&a.ID)
}

func (p *Postgres) ListAudit(ctx context.Context, runID string, limit int) ([]model.AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx, `SELECT id,ts,actor_kind,actor_id,action,resource,run_id,details FROM audit_log WHERE ($1='' OR run_id=$1) ORDER BY id DESC LIMIT $2`, runID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AuditEntry{}
	for rows.Next() {
		var a model.AuditEntry
		var d []byte
		if err := rows.Scan(&a.ID, &a.Time, &a.ActorKind, &a.ActorID, &a.Action, &a.Resource, &a.RunID, &d); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(d, &a.Details)
		out = append(out, a)
	}
	return out, rows.Err()
}
