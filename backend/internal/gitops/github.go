package gitops

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TokenSource yields a GitHub token. Prefer GitHubApp (short-lived,
// repo-scoped installation tokens) over a static PAT.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is a PAT / fine-grained token (fallback; least scope:
// contents:write, pull_requests:write, checks:read on the target repo only).
type StaticToken string

// Token implements TokenSource.
func (s StaticToken) Token(context.Context) (string, error) {
	if s == "" {
		return "", errors.New("no GitHub token configured")
	}
	return string(s), nil
}

// GitHubApp mints installation access tokens:
// POST /app/installations/{installation_id}/access_tokens authenticated
// with an RS256 app JWT (iss = app id, exp <= 10 minutes).
type GitHubApp struct {
	AppID          string
	InstallationID string
	PrivateKeyPEM  []byte
	APIBase        string
	HTTP           *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (a *GitHubApp) jwt() (string, error) {
	block, _ := pem.Decode(a.PrivateKeyPEM)
	if block == nil {
		return "", errors.New("github app: invalid private key PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k8, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k8.(*rsa.PrivateKey)
		if !ok {
			return "", errors.New("github app: key is not RSA")
		}
		key = rk
	} else {
		return "", errors.New("github app: cannot parse private key")
	}
	now := time.Now()
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{"iat": now.Add(-60 * time.Second).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": a.AppID})
	signing := header + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// Token implements TokenSource with caching until 5 minutes before expiry.
func (a *GitHubApp) Token(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && time.Until(a.expires) > 5*time.Minute {
		return a.token, nil
	}
	j, err := a.jwt()
	if err != nil {
		return "", err
	}
	base := a.APIBase
	if base == "" {
		base = "https://api.github.com"
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/app/installations/%s/access_tokens", base, a.InstallationID), nil)
	req.Header.Set("Authorization", "Bearer "+j)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	hc := a.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("github app token: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	a.token, a.expires = out.Token, out.ExpiresAt
	return a.token, nil
}

// GitHub is a minimal REST client for PRs, checks and merges.
type GitHub struct {
	APIBase string
	Tokens  TokenSource
	HTTP    *http.Client
}

// NewGitHub returns a client for api.github.com (or GHES base).
func NewGitHub(apiBase string, ts TokenSource) *GitHub {
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	return &GitHub{APIBase: strings.TrimRight(apiBase, "/"), Tokens: ts, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

func (g *GitHub) call(ctx context.Context, method, path string, body, out any) error {
	tok, err := g.Tokens.Token(ctx)
	if err != nil {
		return err
	}
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.APIBase+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if resp.StatusCode >= 300 {
		msg := string(data)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("github %s %s: HTTP %d: %s", method, path, resp.StatusCode, msg)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// RepoToken returns a token for git transport (clone/push).
func (g *GitHub) RepoToken(ctx context.Context) (string, error) { return g.Tokens.Token(ctx) }

// PullRequest is the subset we use.
type PullRequest struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
	Head    struct {
		SHA string `json:"sha"`
		Ref string `json:"ref"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// CreatePR opens a pull request: POST /repos/{owner}/{repo}/pulls.
func (g *GitHub) CreatePR(ctx context.Context, ownerRepo, head, base, title, body string) (*PullRequest, error) {
	var pr PullRequest
	err := g.call(ctx, http.MethodPost, "/repos/"+ownerRepo+"/pulls", map[string]any{"title": title, "head": head, "base": base, "body": body, "maintainer_can_modify": false}, &pr)
	return &pr, err
}

// GetPR: GET /repos/{owner}/{repo}/pulls/{n}.
func (g *GitHub) GetPR(ctx context.Context, ownerRepo string, n int) (*PullRequest, error) {
	var pr PullRequest
	err := g.call(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d", ownerRepo, n), nil, &pr)
	return &pr, err
}

// CheckState summarises check runs for a ref.
type CheckState struct {
	Total, Pending, Failed, Passed int
}

// Green reports whether every check completed successfully.
func (c CheckState) Green() bool { return c.Total > 0 && c.Pending == 0 && c.Failed == 0 }

// Checks: GET /repos/{owner}/{repo}/commits/{ref}/check-runs.
func (g *GitHub) Checks(ctx context.Context, ownerRepo, ref string) (CheckState, error) {
	var out struct {
		TotalCount int `json:"total_count"`
		CheckRuns  []struct {
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
		} `json:"check_runs"`
	}
	if err := g.call(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/commits/%s/check-runs?per_page=100", ownerRepo, ref), nil, &out); err != nil {
		return CheckState{}, err
	}
	cs := CheckState{Total: len(out.CheckRuns)}
	for _, r := range out.CheckRuns {
		switch {
		case r.Status != "completed":
			cs.Pending++
		case r.Conclusion == "success" || r.Conclusion == "neutral" || r.Conclusion == "skipped":
			cs.Passed++
		default:
			cs.Failed++
		}
	}
	return cs, nil
}

// SquashMerge: PUT /repos/{owner}/{repo}/pulls/{n}/merge with merge_method=squash.
// sha pins the merge to the head that CI validated.
func (g *GitHub) SquashMerge(ctx context.Context, ownerRepo string, n int, sha, title string) error {
	return g.call(ctx, http.MethodPut, fmt.Sprintf("/repos/%s/pulls/%d/merge", ownerRepo, n),
		map[string]any{"merge_method": "squash", "sha": sha, "commit_title": title}, nil)
}
