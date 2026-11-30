import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { applySuppressions, formatSarif, formatText, lintWorkflow, type Rule } from '../src/index.js';
import { main } from '../src/cli.js';

const SHA = 'b4ffde65f46336ab88eb53be808477a3936bae11';
const GOOD = `name: ci
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
concurrency:
  group: ci-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA} # v4
      - uses: ./.github/actions/local
      - run: npm test
        env:
          TITLE: \${{ github.event.pull_request.title }}
`;
const ids = (src: string, opts = {}) => lintWorkflow('wf.yml', src, opts).map((f) => `${f.ruleId}@${f.line}`);

describe('rules', () => {
  it('passes a hardened workflow', () => {
    expect(lintWorkflow('wf.yml', GOOD)).toEqual([]);
  });

  it('unpinned actions and docker images, with allowlist', () => {
    const src = `on: workflow_dispatch
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some/action@main
      - uses: docker://alpine:3.20
      - uses: docker://alpine@sha256:${'a'.repeat(64)}
      - uses: other/action@${SHA}
  reuse:
    uses: org/repo/.github/workflows/x.yml@v1
`;
    expect(ids(src)).toEqual(['unpinned-action@7', 'unpinned-action@8', 'unpinned-action@9', 'unpinned-action@13']);
    expect(ids(src, { allowUnpinned: ['actions/*', 'org/repo/*'] })).toEqual(['unpinned-action@8', 'unpinned-action@9']);
  });

  it('permissions: missing, write-all, workflow-level writes', () => {
    const base = (perm: string) => `on: workflow_dispatch\n${perm}jobs:\n  a:\n    runs-on: x\n    steps: [{run: echo}]\n  b:\n    permissions: write-all\n    runs-on: x\n    steps: [{run: echo}]\n`;
    expect(ids(base(''))).toEqual(['missing-permissions@3', 'excessive-permissions@7']);
    expect(ids(base('permissions: write-all\n'))).toEqual(['excessive-permissions@2', 'excessive-permissions@8']);
    const f = lintWorkflow('wf.yml', base('permissions:\n  contents: write\n  issues: read\n'));
    expect(f[0]).toMatchObject({ ruleId: 'excessive-permissions', line: 2, message: expect.stringContaining('contents') });
  });

  it('missing concurrency only for push/PR triggers', () => {
    const src = (on: string) => `on: ${on}\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{run: echo}]\n`;
    expect(ids(src('[push]'))).toEqual(['missing-concurrency@1']);
    expect(ids(src('schedule'))).toEqual([]);
  });

  it('script injection in run and github-script; env usage is fine', () => {
    const src = `on: issues
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - run: echo "\${{ github.event.issue.title }}"
      - run: |
          echo ok
          git checkout \${{ github.head_ref }}
      - uses: actions/github-script@${SHA}
        with:
          script: console.log("\${{ github.event.comment.body }}")
      - run: echo "$TITLE"
        env:
          TITLE: \${{ github.event.issue.title }}
      - run: echo \${{ github.event.issue.number }}
`;
    const f = lintWorkflow('wf.yml', src);
    expect(f.map((x) => `${x.ruleId}@${x.line}:${x.severity}:${x.kind}`)).toEqual(['script-injection@7:error:risk', 'script-injection@8:error:risk', 'script-injection@13:error:risk']);
  });

  it('dangerous triggers: PR head checkout is an error, plain trigger is reported', () => {
    const src = (ref: string) => `on: pull_request_target
permissions: {}
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@${SHA}
        with:
          ref: ${ref}
`;
    expect(ids(src('${{ github.event.pull_request.head.sha }}'))).toEqual(['missing-concurrency@1', 'dangerous-trigger@9']);
    expect(ids(src('main'))).toEqual(['dangerous-trigger@1', 'missing-concurrency@1']);
  });

  it('severity overrides and custom org rules', () => {
    const rule: Rule = {
      id: 'org/require-timeout',
      kind: 'policy',
      defaultSeverity: 'warning',
      description: 'jobs need timeout-minutes',
      check(wf, ctx) {
        for (const [id, job] of Object.entries(wf.data.jobs as Record<string, Record<string, unknown>>)) if (job['timeout-minutes'] === undefined) ctx.report({ path: ['jobs', id], job: id, message: 'no timeout' });
      },
    };
    const f = lintWorkflow('wf.yml', GOOD, { customRules: [rule], severity: { 'org/require-timeout': 'error' } });
    expect(f).toEqual([{ ruleId: 'org/require-timeout', severity: 'error', kind: 'policy', file: 'wf.yml', line: 12, column: 3, job: 'test', message: 'no timeout' }]);
    expect(ids(`on: [push]\npermissions: {}\njobs: {}\n`, { severity: { 'missing-concurrency': 'off' } })).toEqual([]);
  });
});

describe('YAML safety', () => {
  it('malformed files, duplicate keys and non-mappings become parse-error findings', () => {
    expect(ids('on: [push\njobs:')).toEqual([expect.stringMatching(/^parse-error@/)]);
    expect(ids('on: push\non: pull_request\n')).toEqual([expect.stringMatching(/^parse-error@2/)]);
    expect(ids('- a\n- b\n')).toEqual(['parse-error@1']);
  });

  it('anchors resolve; alias bombs are rejected', () => {
    const anchors = `on: workflow_dispatch
permissions: {}
x-step: &step
  uses: some/action@v1
jobs:
  a:
    runs-on: x
    steps:
      - *step
`;
    expect(ids(anchors)[0]).toMatch(/^unpinned-action@/);
    let bomb = 'a: &a ["x","x","x","x","x","x","x","x","x"]\n';
    for (let i = 0; i < 8; i++) bomb += `${'b'.repeat(i + 1)}: &${'a'.repeat(i + 2)} [${Array(9).fill('*' + 'a'.repeat(i + 1)).join(',')}]\n`;
    expect(ids(bomb)).toEqual(['parse-error@1']);
  });

  it('never evaluates expressions', () => {
    const src = `on: workflow_dispatch\npermissions: {}\njobs:\n  a:\n    runs-on: \${{ fromJSON('["x"]') }}\n    steps:\n      - run: echo \${{ toJSON(github) }}\n`;
    expect(() => lintWorkflow('wf.yml', src)).not.toThrow();
  });
});

describe('suppressions', () => {
  const findings = lintWorkflow('.github/workflows/a.yml', `on: [push]\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{uses: x/y@v1}]\n`);
  it('suppresses with reason; expires', () => {
    const s = [{ rule: 'unpinned-action', file: '.github/workflows/*.yml', job: 'a', reason: 'vendored', expires: '2030-01-01' }];
    const live = applySuppressions(findings, s, new Date('2029-12-31'));
    expect(live.findings.map((f) => f.ruleId)).toEqual(['missing-concurrency']);
    expect(live.suppressed).toHaveLength(1);
    const expired = applySuppressions(findings, s, new Date('2030-01-02'));
    expect(expired.findings).toHaveLength(2);
    expect(expired.expiredSuppressions).toEqual(s);
    expect(formatText(expired)).toMatch(/expired on 2030-01-01/);
    expect(() => applySuppressions(findings, [{ rule: 'x', reason: ' ' }])).toThrow(/reason/);
  });

  it('SARIF structure matches GitHub code scanning expectations', () => {
    const sarif = JSON.parse(formatSarif(applySuppressions(findings)));
    expect(sarif.version).toBe('2.1.0');
    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe('github-actions-policy-lint');
    for (const r of run.results) {
      expect(run.tool.driver.rules[r.ruleIndex].id).toBe(r.ruleId);
      expect(['error', 'warning', 'note']).toContain(r.level);
      expect(r.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
    }
  });
});

describe('cli', () => {
  it('exit codes, fail-on and dry-run', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gapl-'));
    try {
      mkdirSync(join(dir, 'wf'));
      writeFileSync(join(dir, 'wf', 'good.yml'), GOOD);
      writeFileSync(join(dir, 'wf', 'notes.txt'), 'ignored');
      const io = () => {
        const b = { out: '', err: '' };
        return { b, io: { out: (s: string) => void (b.out += s), err: (s: string) => void (b.err += s) } };
      };
      expect(main([join(dir, 'wf')], io().io)).toBe(0);
      writeFileSync(join(dir, 'wf', 'warn.yaml'), `on: workflow_dispatch\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps: [{uses: x/y@v1}]\n`);
      expect(main([join(dir, 'wf')], io().io)).toBe(0);
      expect(main(['--fail-on', 'warning', join(dir, 'wf')], io().io)).toBe(1);
      expect(main(['--fail-on', 'warning', '--dry-run', join(dir, 'wf')], io().io)).toBe(0);
      const s = io();
      expect(main(['--format', 'sarif', join(dir, 'wf')], s.io)).toBe(0);
      expect(JSON.parse(s.b.out).runs[0].results).toHaveLength(1);
      expect(main(['--format', 'xml'], io().io)).toBe(2);
      expect(main([join(dir, 'missing')], io().io)).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
