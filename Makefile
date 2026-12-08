.PHONY: help check check-lessons learn-excerpts keygen worker-key job-pubkey rewrap admin-password dev-api dev-worker dev-web test test-go test-py test-web build lint security up down

help:
	@grep -E '^[a-z-]+:' Makefile | cut -d: -f1

keygen:            ## print fresh secrets for .env (never commit them)
	cd backend && go run ./cmd/fpctl keygen

worker-key:        ## print FLOWPILOT_WORKER_* for one scoped worker: make worker-key ID=worker-1 TENANT=default (needs FLOWPILOT_JOB_HMAC_KEY in env)
	cd backend && go run ./cmd/fpctl worker-key $(ID) $(or $(TENANT),default)

job-pubkey:        ## print FLOWPILOT_JOB_VERIFY_KEYS for worker.env (public keys only; reads the API key-provider env)
	cd backend && go run ./cmd/fpctl job-pubkey

rewrap:            ## re-wrap stored provider keys under the active KEK (ARGS=--dry-run / --all)
	cd backend && go run ./cmd/fpctl rewrap $(ARGS)

admin-password:    ## write a random bootstrap admin password to ./secrets/admin_password (chmod 600)
	@mkdir -p secrets && umask 077 && cd backend && go run ./cmd/fpctl password > ../secrets/admin_password && echo "wrote secrets/admin_password"

dev-api:
	cd backend && FLOWPILOT_STORE=memory go run ./cmd/api

dev-worker:
	cd ai-workers && . .venv/bin/activate && python -m flowpilot_workers.worker

dev-web:
	cd frontend && npm run dev

test: test-go test-py test-web

check: test check-lessons   ## everything CI runs locally (tests + lesson rule)

check-lessons:     ## fail if product code changed without a docs/learn lesson ([no-lesson] opts out)
	scripts/check-lessons

learn-excerpts:    ## regenerate code excerpts in docs/learn from the current code
	python3 scripts/learn_excerpts.py --write

test-go:
	cd backend && go vet ./... && go test -race ./...

test-py:
	cd ai-workers && . .venv/bin/activate && python -m pytest -q

test-web:
	cd frontend && npm test && npm run build

test-live:         ## gated live suites (GitHub, Sentry, LLM, Vault, LocalStack); each skips unless its FLOWPILOT_LIVE_*/FLOWPILOT_TEST_* env is set (BUILDING.md 9)
	cd backend && go test -count=1 -run 'Live' -v ./internal/gitops ./internal/sentry ./internal/kms ./internal/keymgmt
	cd ai-workers && . .venv/bin/activate && python -m pytest -q -rs tests/test_live_llm.py tests/test_kms.py

lint:
	cd frontend && npm run lint

security:          ## needs govulncheck, gosec, pip-audit, bandit, gitleaks on PATH
	cd backend && govulncheck ./... && gosec -quiet ./...
	cd ai-workers && . .venv/bin/activate && pip-audit && bandit -q -r flowpilot_workers
	cd frontend && npm audit --omit=dev
	gitleaks dir . --no-banner

up:
	docker compose up -d --build

down:
	docker compose down
