// Package sandbox runs a repository's configured test commands.
//
// Mode "docker" (recommended) runs each command in a throwaway container
// with no network, dropped capabilities, CPU/memory/pid limits and the
// checkout mounted at /src. Mode "local" runs on the worker host with a
// scrubbed environment and is meant for development only.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// Result of one command.
type Result struct {
	Command  string        `json:"command"`
	ExitCode int           `json:"exitCode"`
	Output   string        `json:"output"`
	Duration time.Duration `json:"duration"`
}

// Runner executes commands.
type Runner struct {
	Mode    string // "docker" | "local"
	Image   string // docker image, e.g. "node:22-bookworm" or "php:8.4-cli"
	Timeout time.Duration
	MaxOut  int
}

// Run executes cmds sequentially in dir and stops at the first failure.
func (r Runner) Run(ctx context.Context, dir string, cmds []string) ([]Result, bool, error) {
	if len(cmds) == 0 {
		return nil, false, errors.New("no test commands configured for this repository")
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	maxOut := r.MaxOut
	if maxOut == 0 {
		maxOut = 64 << 10
	}
	var out []Result
	for _, c := range cmds {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		var cmd *exec.Cmd
		switch r.Mode {
		case "docker":
			if r.Image == "" {
				cancel()
				return out, false, errors.New("sandbox image not configured")
			}
			cmd = exec.CommandContext(cctx, "docker", "run", "--rm", "--network", "none",
				"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512",
				"--memory", "2g", "--cpus", "2", "--user", "1000:1000",
				"-v", dir+":/src", "-w", "/src", r.Image, "sh", "-c", c)
		case "local", "":
			cmd = exec.CommandContext(cctx, "sh", "-c", c)
			cmd.Dir = dir
			// Scrubbed env: no API keys, tokens or DB URLs leak into test code.
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "CI=true", "LANG=C.UTF-8"}
		default:
			cancel()
			return out, false, fmt.Errorf("unknown sandbox mode %q", r.Mode)
		}
		var buf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &buf, &buf
		start := time.Now()
		err := cmd.Run()
		cancel()
		res := Result{Command: c, Duration: time.Since(start)}
		s := buf.String()
		if len(s) > maxOut {
			s = "…(truncated)…\n" + s[len(s)-maxOut:]
		}
		res.Output = s
		var ee *exec.ExitError
		switch {
		case err == nil:
		case errors.As(err, &ee):
			res.ExitCode = ee.ExitCode()
		default:
			res.ExitCode = -1
			res.Output += "\n" + err.Error()
		}
		out = append(out, res)
		if res.ExitCode != 0 {
			return out, false, nil
		}
	}
	return out, true, nil
}
