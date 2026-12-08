// Command fpctl is FlowPilot's admin helper: key and password generation.
//
//	fpctl keygen               print fresh FLOWPILOT_* secrets for .env
//	fpctl password             print a random password for the bootstrap admin file
//	fpctl pubkey               print the workflow-signing public key
//	fpctl worker-key ID TENANT print FLOWPILOT_WORKER_KEY for one scoped worker
//	                           (reads FLOWPILOT_JOB_HMAC_KEY; give the output ONLY to that worker)
//	fpctl job-pubkey           print FLOWPILOT_JOB_VERIFY_KEYS for workers (public keys only)
//	fpctl rewrap [--dry-run] [--all]  re-wrap stored provider keys under the active KEK
//	                           (API env; --all also refreshes envelopes after a KMS key rotation)
//	fpctl kms rotate           create a new Vault Transit KEK version (then run rewrap)
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/config"
	"github.com/SkinnyShugo/flowpilot/backend/internal/keymgmt"
	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"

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
	case "job-pubkey":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st := kms.FromEnv(os.Getenv("FLOWPILOT_ENV") == "production")
		st.LocalSigningKey = os.Getenv("FLOWPILOT_SIGNING_KEY")
		b, err := kms.Build(ctx, st)
		die(err)
		var parts []string
		for kid, pub := range b.Signer.Trusted() {
			parts = append(parts, kid+"="+base64.StdEncoding.EncodeToString(pub))
		}
		sort.Strings(parts)
		fmt.Printf("FLOWPILOT_JOB_VERIFY_KEYS=%s\n", strings.Join(parts, ","))
	case "rewrap":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		cfg, err := config.Load()
		die(err)
		b, err := kms.Build(ctx, cfg.KMS)
		die(err)
		kr, err := secrets.BuildKeyring(cfg.MasterKeys, cfg.ActiveKeyID, b.KEK)
		die(err)
		pg, err := store.NewPostgres(ctx, cfg.DatabaseURL)
		die(err)
		defer pg.Close()
		flags := strings.Join(os.Args[2:], " ")
		rep, err := keymgmt.RewrapProviders(ctx, pg, kr, strings.Contains(flags, "--dry-run"), strings.Contains(flags, "--all"))
		out, _ := json.Marshal(rep)
		fmt.Println(string(out))
		die(err)
	case "kms":
		if len(os.Args) != 3 || os.Args[2] != "rotate" {
			fmt.Fprintln(os.Stderr, "usage: fpctl kms rotate")
			os.Exit(2)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st := kms.FromEnv(os.Getenv("FLOWPILOT_ENV") == "production")
		st.SigningProvider = kms.Local // only the KEK is rotated here
		st.LocalSigningKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		b, err := kms.Build(ctx, st)
		die(err)
		vk, ok := b.KEK.(*kms.VaultKEK)
		if !ok {
			die(fmt.Errorf("kms rotate supports FLOWPILOT_KMS_PROVIDER=vault; for AWS KMS enable automatic key rotation on the key"))
		}
		die(vk.Rotate(ctx))
		fmt.Println("rotated", vk.ID(), "- now run: fpctl rewrap --all")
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

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
