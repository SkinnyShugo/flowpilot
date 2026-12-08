// Package sentry is a small client for the Sentry REST API plus webhook
// verification, PII redaction and impact scoring for the autofix pipeline.
//
// Endpoints used (verified against docs.sentry.io):
//
//	GET /api/0/projects/{org}/{project}/issues/                 (list; Link-header cursor pagination)
//	GET /api/0/organizations/{org}/issues/{issue_id}/           (issue details)
//	GET /api/0/organizations/{org}/issues/{issue_id}/events/latest/ (latest event incl. stack trace)
//
// Note: Sentry marks the project-issues list as deprecated in favour of
// GET /api/0/organizations/{org}/issues/?project=<numeric id>; ListOrgIssues
// supports that form. Required token scope: event:read (least privilege).
package sentry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Client talks to one Sentry region (e.g. https://de.sentry.io).
type Client struct {
	BaseURL    string
	token      string
	HTTP       *http.Client
	MaxRetries int
	sleep      func(time.Duration)
}

// NewClient builds a client. The token must never be logged.
func NewClient(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), token: token,
		HTTP: &http.Client{Timeout: 30 * time.Second}, MaxRetries: 3, sleep: time.Sleep}
}

// Issue is the subset of the Sentry issue (group) object we use.
type Issue struct {
	ID        string                    `json:"id"`
	ShortID   string                    `json:"shortId"`
	Title     string                    `json:"title"`
	Culprit   string                    `json:"culprit"`
	Permalink string                    `json:"permalink"`
	Level     string                    `json:"level"`
	Status    string                    `json:"status"`
	Count     string                    `json:"count"`
	UserCount int                       `json:"userCount"`
	FirstSeen time.Time                 `json:"firstSeen"`
	LastSeen  time.Time                 `json:"lastSeen"`
	Substatus string                    `json:"substatus,omitempty"` // e.g. "regressed", "new"
	Project   struct{ ID, Slug string } `json:"project"`
	Metadata  map[string]any            `json:"metadata"`
}

// Frame is one stack frame from an exception entry.
type Frame struct {
	Filename string  `json:"filename"`
	AbsPath  string  `json:"absPath"`
	Module   string  `json:"module"`
	Function string  `json:"function"`
	LineNo   int     `json:"lineNo"`
	ColNo    int     `json:"colNo"`
	InApp    bool    `json:"inApp"`
	Context  [][]any `json:"context,omitempty"`
}

// Event is the subset of the event object we use. Entries are kept raw
// because their shape depends on entry type.
type Event struct {
	EventID     string                        `json:"eventID"`
	GroupID     string                        `json:"groupID"`
	Title       string                        `json:"title"`
	Message     string                        `json:"message"`
	Platform    string                        `json:"platform"`
	DateCreated time.Time                     `json:"dateCreated"`
	Tags        []struct{ Key, Value string } `json:"tags"`
	Entries     []struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	} `json:"entries"`
	Release *struct {
		Version    string `json:"version"`
		LastCommit *struct {
			ID      string `json:"id"`
			Message string `json:"message"`
		} `json:"lastCommit"`
	} `json:"release"`
	Fingerprints []string `json:"fingerprints,omitempty"`
}

// Tag returns a tag value.
func (e *Event) Tag(key string) string {
	for _, t := range e.Tags {
		if t.Key == key {
			return t.Value
		}
	}
	return ""
}

// Exception is one parsed exception value.
type Exception struct {
	Type   string  `json:"type"`
	Value  string  `json:"value"`
	Frames []Frame `json:"frames"`
}

// Exceptions extracts exception values and frames.
func (e *Event) Exceptions() []Exception {
	var out []Exception
	for _, en := range e.Entries {
		if en.Type != "exception" {
			continue
		}
		var d struct {
			Values []struct {
				Type       string `json:"type"`
				Value      string `json:"value"`
				Stacktrace *struct {
					Frames []Frame `json:"frames"`
				} `json:"stacktrace"`
			} `json:"values"`
		}
		if json.Unmarshal(en.Data, &d) != nil {
			continue
		}
		for _, v := range d.Values {
			ex := Exception{Type: v.Type, Value: v.Value}
			if v.Stacktrace != nil {
				ex.Frames = v.Stacktrace.Frames
			}
			out = append(out, ex)
		}
	}
	return out
}

// Breadcrumb is one breadcrumb.
type Breadcrumb struct {
	Timestamp string         `json:"timestamp"`
	Category  string         `json:"category"`
	Level     string         `json:"level"`
	Message   string         `json:"message"`
	Data      map[string]any `json:"data,omitempty"`
}

// Breadcrumbs extracts breadcrumbs (last n).
func (e *Event) Breadcrumbs(n int) []Breadcrumb {
	for _, en := range e.Entries {
		if en.Type != "breadcrumbs" {
			continue
		}
		var d struct {
			Values []Breadcrumb `json:"values"`
		}
		if json.Unmarshal(en.Data, &d) == nil {
			if n > 0 && len(d.Values) > n {
				return d.Values[len(d.Values)-n:]
			}
			return d.Values
		}
	}
	return nil
}

// APIError is a non-2xx response.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string { return fmt.Sprintf("sentry api: HTTP %d: %s", e.Status, e.Body) }

// do performs a GET with rate-limit aware backoff. It honours Retry-After
// and X-Sentry-Rate-Limit-Reset on 429, and backs off on 5xx.
func (c *Client) do(ctx context.Context, path string, q url.Values, out any) (http.Header, error) {
	u := c.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return c.doURL(ctx, u, out)
}

func (c *Client) doURL(ctx context.Context, u string, out any) (http.Header, error) {
	var lastErr error
	for attempt := 0; attempt <= c.MaxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		hc := *c.HTTP
		hc.CheckRedirect = noRedirect // a 30x must never steer the bearer token elsewhere
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			c.sleep(backoff(attempt))
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusTooManyRequests:
			lastErr = &APIError{Status: resp.StatusCode, Body: "rate limited"}
			c.sleep(retryAfter(resp.Header, attempt))
			continue
		case resp.StatusCode >= 500:
			lastErr = &APIError{Status: resp.StatusCode, Body: truncate(string(body), 200)}
			c.sleep(backoff(attempt))
			continue
		case resp.StatusCode >= 300:
			return resp.Header, &APIError{Status: resp.StatusCode, Body: truncate(string(body), 200)}
		}
		// Proactively slow down when the window is nearly exhausted.
		if rem, err := strconv.Atoi(resp.Header.Get("X-Sentry-Rate-Limit-Remaining")); err == nil && rem <= 1 {
			c.sleep(retryAfter(resp.Header, 0))
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				return resp.Header, fmt.Errorf("decode sentry response: %w", err)
			}
		}
		return resp.Header, nil
	}
	return nil, lastErr
}

func backoff(attempt int) time.Duration {
	d := time.Duration(1<<attempt) * 500 * time.Millisecond
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

func retryAfter(h http.Header, attempt int) time.Duration {
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s >= 0 {
		return min(time.Duration(s)*time.Second, 60*time.Second)
	}
	if reset, err := strconv.ParseInt(h.Get("X-Sentry-Rate-Limit-Reset"), 10, 64); err == nil {
		d := time.Until(time.Unix(reset, 0))
		if d > 0 && d < 60*time.Second {
			return d
		}
	}
	return backoff(attempt)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

var linkRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next";\s*results="(true|false)";\s*cursor="([^"]*)"`)

// NextCursor parses Sentry's Link header and returns the next cursor, if
// there are more results.
func NextCursor(h http.Header) (string, bool) {
	for _, m := range linkRe.FindAllStringSubmatch(h.Get("Link"), -1) {
		if m[2] == "true" {
			return m[3], true
		}
	}
	return "", false
}

// ListOptions filters issue listing.
type ListOptions struct {
	Query    string // default "is:unresolved"
	Sort     string // "new" (first seen) by default
	Limit    int    // per page, max 100
	MaxPages int    // safety cap, default 3
}

func (o ListOptions) values() url.Values {
	q := url.Values{}
	query := o.Query
	if query == "" {
		query = "is:unresolved"
	}
	q.Set("query", query)
	sort := o.Sort
	if sort == "" {
		sort = "new"
	}
	q.Set("sort", sort)
	limit := o.Limit
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	q.Set("limit", strconv.Itoa(limit))
	return q
}

// ListProjectIssues lists issues for a project following Link cursors.
func (c *Client) ListProjectIssues(ctx context.Context, org, project string, o ListOptions) ([]Issue, error) {
	if org == "" || project == "" {
		return nil, errors.New("sentry org and project slugs are required")
	}
	if !validSlug(org) || !validSlug(project) {
		return nil, ErrBadIdentifier
	}
	path := fmt.Sprintf("/api/0/projects/%s/%s/issues/", url.PathEscape(org), url.PathEscape(project))
	return c.paginate(ctx, path, o)
}

// ListOrgIssues uses the non-deprecated org endpoint with a numeric project id.
func (c *Client) ListOrgIssues(ctx context.Context, org, projectID string, o ListOptions) ([]Issue, error) {
	if !validSlug(org) || (projectID != "" && !numericRe.MatchString(projectID)) {
		return nil, ErrBadIdentifier
	}
	path := fmt.Sprintf("/api/0/organizations/%s/issues/", url.PathEscape(org))
	q := o.values()
	if projectID != "" {
		q.Set("project", projectID)
	}
	return c.paginateQ(ctx, path, q, o.MaxPages)
}

func (c *Client) paginate(ctx context.Context, path string, o ListOptions) ([]Issue, error) {
	return c.paginateQ(ctx, path, o.values(), o.MaxPages)
}

func (c *Client) paginateQ(ctx context.Context, path string, q url.Values, maxPages int) ([]Issue, error) {
	if maxPages <= 0 {
		maxPages = 3
	}
	var all []Issue
	for page := 0; page < maxPages; page++ {
		var batch []Issue
		h, err := c.do(ctx, path, q, &batch)
		if err != nil {
			return all, err
		}
		all = append(all, batch...)
		next, more := NextCursor(h)
		if !more {
			break
		}
		q.Set("cursor", next)
	}
	return all, nil
}

// GetIssue fetches issue details.
func (c *Client) GetIssue(ctx context.Context, org, issueID string) (*Issue, error) {
	var is Issue
	if !validSlug(org) || !numericRe.MatchString(issueID) {
		return nil, ErrBadIdentifier
	}
	_, err := c.do(ctx, fmt.Sprintf("/api/0/organizations/%s/issues/%s/", url.PathEscape(org), url.PathEscape(issueID)), nil, &is)
	return &is, err
}

// LatestEvent fetches the latest event of an issue. environment is
// optional (documented "environment" query parameter), e.g. "staging".
func (c *Client) LatestEvent(ctx context.Context, org, issueID string, environment ...string) (*Event, error) {
	var ev Event
	var q url.Values
	if len(environment) > 0 && environment[0] != "" {
		q = url.Values{"environment": {environment[0]}}
	}
	if !validSlug(org) || !numericRe.MatchString(issueID) {
		return nil, ErrBadIdentifier
	}
	_, err := c.do(ctx, fmt.Sprintf("/api/0/organizations/%s/issues/%s/events/latest/", url.PathEscape(org), url.PathEscape(issueID)), q, &ev)
	return &ev, err
}
