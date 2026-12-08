## What and why

<!-- One paragraph: what changes and the user-visible effect. -->

## Security impact

<!-- Threat-model impact (authn/authz, secrets, LLM output, injection, SSRF...). "None" is a valid answer if you explain why. -->

## Checklist

- [ ] Tests added/updated (security controls have `TestSec*` / `test_security*` regression tests)
- [ ] **Lesson added/updated** under `docs/learn/` (excerpts regenerated with `make learn-excerpts`), **or** `[no-lesson]` below with a reason
- [ ] `make check` passes locally (tests + `scripts/check-lessons`)
- [ ] SECURITY.md / BUILDING.md updated if a control or setup step changed
- [ ] No secrets, tokens or real personal data in code, tests, fixtures or screenshots
- [ ] Does not automate production promotion

<!-- Opt-out (only for changes that teach nothing new): put [no-lesson] here and say why. -->
