// Command fpctl is FlowPilot's admin helper: key and password generation.
//
//	fpctl keygen               print fresh FLOWPILOT_* secrets for .env
//	fpctl password             print a random password for the bootstrap admin file
//	fpctl pubkey               print the workflow-signing public key
//	fpctl worker-key ID TENANT print FLOWPILOT_WORKER_KEY for one scoped worker
//	                           (reads FLOWPILOT_JOB_HMAC_KEY; give the output ONLY to that worker)
package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
)

func rnd(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: fpctl keygen | password | pubkey")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		fmt.Printf("FLOWPILOT_MASTER_KEYS=k1:%s\nFLOWPILOT_ACTIVE_KEY_ID=k1\nFLOWPILOT_SIGNING_KEY=%s\nFLOWPILOT_JOB_HMAC_KEY=%s\nFLOWPILOT_JWT_SECRET=%s\n",
			rnd(32), rnd(32), rnd(32), rnd(48))
	case "password":
		// A random 24-byte password for FLOWPILOT_BOOTSTRAP_ADMIN_PASSWORD_FILE.
		fmt.Println(rnd(24))
	case "pubkey":
		s, err := secrets.NewWorkflowSigner(envOr("FLOWPILOT_SIGNING_KEY_ID", "wk1"), os.Getenv("FLOWPILOT_SIGNING_KEY"), nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(s.PublicKey())
	case "worker-key":
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: fpctl worker-key WORKER_ID TENANT")
			os.Exit(2)
		}
		master, err := base64.StdEncoding.DecodeString(os.Getenv("FLOWPILOT_JOB_HMAC_KEY"))
		if err != nil || len(master) < 32 {
			fmt.Fprintln(os.Stderr, "FLOWPILOT_JOB_HMAC_KEY must be set (base64, >= 32 bytes)")
			os.Exit(1)
		}
		fmt.Printf("FLOWPILOT_WORKER_ID=%s\nFLOWPILOT_TENANT=%s\nFLOWPILOT_WORKER_KEY=%s\n", os.Args[2], os.Args[3],
			base64.StdEncoding.EncodeToString(secrets.WorkerKey(master, os.Args[3], os.Args[2])))
	default:
		fmt.Fprintln(os.Stderr, "unknown command")
		os.Exit(2)
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
