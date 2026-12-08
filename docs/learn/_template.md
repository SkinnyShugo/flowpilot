# NN — Lesson title

> **Course:** [index](00-index.md) · previous: [NN-1](...) · next: [NN+1](...)

## Learning goals

- After this lesson you can … (3–5 concrete, testable goals)

## Files covered

| File | What it does |
|---|---|
| `path/to/file.go` | one line |

## Concepts first

Teach every language feature, library and idea the code below uses **before**
showing the code: what it is, a tiny standalone example, and the one gotcha
that matters here. Assume the reader knows programming but not this language.

## The code, walked through

One subsection per excerpt. Never paste code by hand: add a marker and run
`make learn-excerpts`, which fills in the exact file and line range.

<!-- excerpt path="backend/cmd/fpctl/main.go" from="func rnd(" to="^}" -->
`backend/cmd/fpctl/main.go` lines 33–39

```go
func rnd(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}
```
<!-- /excerpt -->

Walk through it section by section, line by line for the important parts:

1. **Line N** — what it does and why.
2. …

## Why it is designed this way

Alternatives considered and the trade-offs.

## Security notes

What could go wrong, which control prevents it, and the test that proves it
(`TestSec…`).

## Try it

A hands-on exercise with exact commands and the expected result. Include one
"break it" step (change something, watch a test fail, revert).

## Recap

- 3–5 bullets.
