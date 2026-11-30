# github-actions-policy-lint

[![CI](https://github.com/winplaybox-npm/github-actions-policy-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/winplaybox-npm/github-actions-policy-lint/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/github-actions-policy-lint.svg)](https://www.npmjs.com/package/github-actions-policy-lint)

Static policy checker for GitHub Actions workflow files. It reports file and line for each finding, supports configurable and organization-specific rules and suppressions that expire, and outputs text, JSON or SARIF. It needs no GitHub token. It never runs workflows, commands or `${{ }}` expressions; it only parses YAML and matches patterns.

## CLI

```sh
npx github-actions-policy-lint                      # scans .github/workflows
npx github-actions-policy-lint --fail-on warning .github/workflows/release.yml
npx github-actions-policy-lint --format sarif > actions.sarif
npx github-actions-policy-lint --dry-run            # report only, always exit 0
```

| Exit code | Meaning |
| --- | --- |
| 0 | no finding at or above `--fail-on` (default `error`) |
| 1 | at least one finding at or above `--fail-on` |
| 2 | usage, config or file error |

Malformed YAML, duplicate keys and non-mapping documents are reported as `parse-error` findings with severity `error`. YAML anchors are resolved; alias expansion is capped to block "billion laughs" documents.

## Rules

Each finding has a `kind`. `risk` means the pattern is known to enable attacks in some setups. `policy` means hardening or consistency. **No finding proves the workflow is exploitable**; treat them as review prompts.

<a id="unpinned-action"></a>**unpinned-action** (risk, warning). Third-party `uses:` refs that are not a 40-character commit SHA, and `docker://` images without a `@sha256:` digest. Tags and branches can be moved to new code. Local `./` actions are ignored. You can allow trusted owners with `allowUnpinned: ["actions/*"]`.

```yaml
- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
```

<a id="excessive-permissions"></a>**excessive-permissions** (policy, warning). `permissions: write-all`, or write scopes at workflow level. Use read-only permissions at the top and grant writes to the jobs that need them.

<a id="missing-permissions"></a>**missing-permissions** (policy, warning). A job has no `permissions`, and neither does the workflow, so the repository default token permissions apply. Fix it with `permissions: { contents: read }` at the top.

<a id="missing-concurrency"></a>**missing-concurrency** (policy, note). A push or PR workflow has no `concurrency` group. Fix:

```yaml
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
```

<a id="script-injection"></a>**script-injection** (risk, error). Attacker-controlled event fields are used directly in `run:` or `actions/github-script` `script:`. Examples are issue, PR and comment titles and bodies, commit messages, `head_ref` and `pull_request.head.ref`. Pass them through `env:` instead:

```yaml
- run: echo "$TITLE"
  env:
    TITLE: ${{ github.event.issue.title }}
```

<a id="dangerous-trigger"></a>**dangerous-trigger** (risk). `pull_request_target` and `workflow_run` run with secrets and a write token.

- Checking out the PR head (`github.event.pull_request.head.sha/ref`, `github.head_ref`, `refs/pull/…`) in such a workflow is reported with severity `error`.
- If the trigger has no PR checkout, the trigger alone is still reported for review.

## Configuration

```json
{
  "allowUnpinned": ["actions/*", "my-org/*"],
  "severity": { "missing-concurrency": "off", "unpinned-action": "error" },
  "suppressions": [
    { "rule": "dangerous-trigger", "file": ".github/workflows/labeler.yml", "reason": "only applies labels, no checkout", "expires": "2026-12-31" }
  ]
}
```

- Every suppression needs a `reason`. Expired suppressions stop applying and are listed as warnings.
- `file` is a glob and `job` is optional.

## Organization rules (API)

```ts
import { lintWorkflow, applySuppressions, formatSarif, type Rule } from 'github-actions-policy-lint';

const requireTimeout: Rule = {
  id: 'org/require-timeout', kind: 'policy', defaultSeverity: 'warning',
  description: 'Jobs must set timeout-minutes',
  check(wf, ctx) {
    for (const [id, job] of Object.entries(wf.data.jobs as Record<string, any>))
      if (job['timeout-minutes'] === undefined) ctx.report({ path: ['jobs', id], job: id, message: 'missing timeout-minutes' });
  },
};
const findings = lintWorkflow('.github/workflows/ci.yml', source, { customRules: [requireTimeout] });
```

## GitHub Action example (code scanning)

```yaml
name: workflow-lint
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npx github-actions-policy-lint --format sarif > actions.sarif || true
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: actions.sarif }
      - run: npx github-actions-policy-lint --fail-on error
```

## License

MIT
