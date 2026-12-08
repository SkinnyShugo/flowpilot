package gitops

import (
	"fmt"
	"strings"
)

// MergePolicy is per-repo. The zero value is the safe default: a human must
// approve every staging merge.
type MergePolicy struct {
	// AutoMergeStaging allows FlowPilot to squash-merge the fix PR into the
	// staging branch once CI is green. Default false (require approval).
	AutoMergeStaging bool `json:"autoMergeStaging"`
	// StagingBranch is the only branch FlowPilot may ever merge into.
	StagingBranch string `json:"stagingBranch"`
	// TestCommands are run in the sandbox. They come ONLY from operator
	// config (FLOWPILOT_REPO_POLICIES), never from run input or model output.
	TestCommands []string `json:"testCommands"`
}

// productionNames can never be a merge target, whatever the config says.
var productionNames = []string{"main", "master", "production", "prod", "release"}

// CheckMergeTarget enforces "never auto-merge to main/production".
func (p MergePolicy) CheckMergeTarget(base string) error {
	staging := p.StagingBranch
	if staging == "" {
		staging = "staging"
	}
	for _, n := range productionNames {
		if strings.EqualFold(base, n) || strings.EqualFold(staging, n) {
			return fmt.Errorf("merging into %q is forbidden: production promotion is always a human action", base)
		}
	}
	if base != staging {
		return fmt.Errorf("PR base %q is not the configured staging branch %q", base, staging)
	}
	return nil
}
