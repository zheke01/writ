# Contributing to Writ

Thanks for looking at Writ. It is small on purpose, so please keep changes small and easy to review.

## Setup

Requires Node 22 or newer. The code is plain JavaScript (ESM), with no build step.

```
npm install
npm run keys     # demo keys in .data/keys.json (git-ignored)
npm test         # node:test, must pass before you open a pull request
```

## Tests first

Write a failing test before the code that makes it pass. Tests live in `test/` and use `node:test`. Security-relevant behaviour (signatures, digests, policy clauses, receipts) needs a test that would fail if the check were removed.

## One dependency

Writ has one runtime dependency, `@anthropic-ai/sdk`, used only by the UI and the agent loop. The verifier core in `src/` uses Node built-ins only. Do not add a dependency without opening an issue first. Prefer `node:crypto`, `node:http` and `fetch` over a new package.

## Commits and attribution

- Keep commits focused, and write a subject line in the form `type: summary` (for example `fix:`, `feat:`, `docs:`, `test:`).
- If an AI assistant wrote part of a change, add a `Co-Authored-By:` trailer for it at the end of the commit message, after a blank line.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contribution is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).
