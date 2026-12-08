// Command fpctl is FlowPilot's admin helper: key and password generation.
//
//	fpctl keygen               print fresh FLOWPILOT_* secrets for .env
//	fpctl password             print a random password for the bootstrap admin file
//	fpctl pubkey               print the workflow-signing public key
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
