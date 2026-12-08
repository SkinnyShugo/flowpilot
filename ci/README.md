# CI workflow (pending activation)

`github-actions-ci.yml` is the GitHub Actions pipeline (Go vet/test -race +
govulncheck, pytest, frontend typecheck/lint/test/build, gitleaks; permissions
`contents: read`, `persist-credentials: false`).

It lives here because the token used for the initial push could not write
`.github/workflows/` (no `workflows` permission). To activate it:

```bash
mkdir -p .github/workflows && git mv ci/github-actions-ci.yml .github/workflows/ci.yml
git commit -m "ci: enable GitHub Actions" && git push
```
