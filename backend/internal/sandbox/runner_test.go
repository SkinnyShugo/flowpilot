package sandbox

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestLocalRunner(t *testing.T) {
	t.Setenv("SUPER_SECRET", "leak")
	r := Runner{Mode: "local"}
	res, ok, err := r.Run(context.Background(), t.TempDir(), []string{"echo hi", "echo ${SUPER_SECRET:-clean}", "exit 3", "echo never"})
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if len(res) != 3 || res[2].ExitCode != 3 {
		t.Fatalf("results = %+v", res)
	}
	if !strings.Contains(res[1].Output, "clean") {
		t.Fatal("environment was not scrubbed")
	}
	_ = os.Getenv
}
