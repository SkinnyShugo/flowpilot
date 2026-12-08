package gitops

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// PRFacts are the VCS facts an approval decision is checked against: the
// LIVE head SHA, the PR author and every commit author/committer. They are
// always fetched from the VCS at decision time, never taken from the run or
// approval rows (which a database writer could edit).
type PRFacts struct {
	HeadSHA     string
	AuthorLogin string
	Logins      []string // commit author + committer logins (lower-case)
	Emails      []string // commit author + committer emails (lower-case)
}

// PRFactsSource resolves PRFacts for owner/repo#number.
type PRFactsSource interface {
	PRFacts(ctx context.Context, ownerRepo string, number int) (*PRFacts, error)
}

// ErrNoVCS is returned by the stub when no VCS is configured. Callers fail
// closed for approvals bound to a PR.
var ErrNoVCS = errors.New("VCS is not configured; cannot verify PR facts")

// NoVCS is the stub PRFactsSource used until a real VCS is connected.
type NoVCS struct{}

// PRFacts always fails closed.
func (NoVCS) PRFacts(context.Context, string, int) (*PRFacts, error) { return nil, ErrNoVCS }

// PRFacts implements PRFactsSource with the GitHub REST API.
func (g *GitHub) PRFacts(ctx context.Context, ownerRepo string, number int) (*PRFacts, error) {
	var pr struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
		User struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	if err := g.call(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d", ownerRepo, number), nil, &pr); err != nil {
		return nil, err
	}
	var commits []struct {
		Author    *struct{ Login string } `json:"author"`
		Committer *struct{ Login string } `json:"committer"`
		Commit    struct {
			Author    struct{ Email string } `json:"author"`
			Committer struct{ Email string } `json:"committer"`
		} `json:"commit"`
	}
	if err := g.call(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d/commits?per_page=100", ownerRepo, number), nil, &commits); err != nil {
		return nil, err
	}
	f := &PRFacts{HeadSHA: pr.Head.SHA, AuthorLogin: strings.ToLower(pr.User.Login)}
	add := func(list *[]string, v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			return
		}
		for _, x := range *list {
			if x == v {
				return
			}
		}
		*list = append(*list, v)
	}
	add(&f.Logins, pr.User.Login)
	for _, c := range commits {
		if c.Author != nil {
			add(&f.Logins, c.Author.Login)
		}
		if c.Committer != nil {
			add(&f.Logins, c.Committer.Login)
		}
		add(&f.Emails, c.Commit.Author.Email)
		add(&f.Emails, c.Commit.Committer.Email)
	}
	if f.HeadSHA == "" {
		return nil, errors.New("VCS returned no head SHA")
	}
	return f, nil
}
