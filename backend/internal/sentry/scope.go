package sentry

import (
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

var thirdPartyMarkers = []string{"node_modules/", "vendor/", "site-packages/", "dist-packages/", "/usr/lib/", "<anonymous>", "webpack/runtime", "/go/pkg/mod/"}

// MappedFrame is a frame resolved (or not) to a repository file.
type MappedFrame struct {
	Frame
	RepoPath string `json:"repoPath,omitempty"`
	Skipped  bool   `json:"skipped"`
	Reason   string `json:"reason,omitempty"`
}

// MapFrames resolves in-app frames to files that exist in repoDir.
// stripPrefixes are deployment path prefixes to remove, e.g.
// "/var/www/html/", "app:///", "webpack:///./". Third-party frames are
// marked skipped and never edited.
func MapFrames(frames []Frame, repoDir string, stripPrefixes []string) []MappedFrame {
	out := make([]MappedFrame, 0, len(frames))
	for _, f := range frames {
		mf := MappedFrame{Frame: f}
		p := f.AbsPath
		if p == "" {
			p = f.Filename
		}
		lp := strings.ToLower(p)
		third := !f.InApp
		for _, m := range thirdPartyMarkers {
			if strings.Contains(lp, m) {
				third = true
			}
		}
		if third {
			mf.Skipped, mf.Reason = true, "third-party frame"
			out = append(out, mf)
			continue
		}
		if rp := resolve(p, repoDir, stripPrefixes); rp != "" {
			mf.RepoPath = rp
		} else {
			mf.Skipped, mf.Reason = true, "file not found in repository"
		}
		out = append(out, mf)
	}
	return out
}

func resolve(p, repoDir string, strip []string) string {
	candidates := []string{p}
	for _, s := range strip {
		if strings.HasPrefix(p, s) {
			candidates = append(candidates, strings.TrimPrefix(p, s))
		}
	}
	// Progressive suffix matching: a/b/c.go, b/c.go, c.go.
	clean := strings.TrimLeft(path.Clean("/"+strings.TrimPrefix(strings.TrimPrefix(p, "app://"), "webpack://")), "/")
	parts := strings.Split(clean, "/")
	for i := range parts {
		candidates = append(candidates, strings.Join(parts[i:], "/"))
	}
	for _, c := range candidates {
		c = strings.TrimLeft(path.Clean("/"+c), "/") // blocks ../ traversal
		if c == "" || c == "." {
			continue
		}
		if repoDir == "" {
			continue
		}
		full := filepath.Join(repoDir, filepath.FromSlash(c))
		if st, err := os.Stat(full); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// ImpactInput feeds the impact score.
type ImpactInput struct {
	Users       int
	Events      int
	Level       string
	Regression  bool
	Environment string
}

// ImpactScore is a 0..100 heuristic used to prioritise and gate fixes.
//
//	users      up to 35  (log scale)
//	frequency  up to 25  (log scale)
//	level      fatal 20, error 15, warning 6, else 2
//	regression +10
//	env        production +10, staging +4
func ImpactScore(in ImpactInput) float64 {
	s := math.Min(35, 10*math.Log10(float64(in.Users)+1)*1.75)
	s += math.Min(25, 6*math.Log10(float64(in.Events)+1))
	switch strings.ToLower(in.Level) {
	case "fatal":
		s += 20
	case "error":
		s += 15
	case "warning":
		s += 6
	default:
		s += 2
	}
	if in.Regression {
		s += 10
	}
	switch strings.ToLower(in.Environment) {
	case "production", "prod":
		s += 10
	case "staging":
		s += 4
	}
	return math.Round(math.Min(100, s)*10) / 10
}

// Atoi parses Sentry's string counts.
func Atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// DedupeKey is the state-store key for "never fix the same issue twice".
func DedupeKey(issueID string, fingerprints []string, title string) string {
	fp := strings.Join(fingerprints, "|")
	if fp == "" {
		fp = title
	}
	return "sentry:" + issueID + ":" + fp
}
