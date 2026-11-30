#!/usr/bin/env node
import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { formatJson, formatSarif, formatText } from './format.js';
import { applySuppressions, atLeast, lintWorkflow, type Suppression } from './lint.js';
import type { LintOptions, Severity } from './rules.js';

const USAGE = `Usage: github-actions-policy-lint [options] [files or dirs...]   (default: .github/workflows)

Options:
  --format text|json|sarif
  --config <file>        JSON: { allowUnpinned?: string[], severity?: {rule: level|'off'}, suppressions?: [{rule, file?, job?, reason, expires?}] }
  --fail-on error|warning|note   Minimum severity that fails (default error)
  --dry-run              Report only; always exit 0

Exit codes: 0 nothing at/above --fail-on, 1 findings at/above --fail-on, 2 usage/config error.
`;

export interface CliIo {
  out(s: string): void;
  err(s: string): void;
}
const stdio: CliIo = { out: (s) => void process.stdout.write(s), err: (s) => void process.stderr.write(s) };

function collect(paths: string[]): string[] {
  const files: string[] = [];
  for (const p of paths) {
    if (!existsSync(p)) throw new Error(`no such file or directory: ${p}`);
    try {
      for (const name of readdirSync(p).sort()) if (/\.ya?ml$/i.test(name)) files.push(join(p, name));
    } catch {
      files.push(p);
    }
  }
  return files;
}

export function main(argv: string[], io: CliIo = stdio, now?: Date): number {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: { format: { type: 'string', default: 'text' }, config: { type: 'string' }, 'fail-on': { type: 'string', default: 'error' }, 'dry-run': { type: 'boolean' }, help: { type: 'boolean', short: 'h' } },
    });
    if (values.help) return io.out(USAGE), 0;
    const format = values.format as string;
    const failOn = values['fail-on'] as Severity;
    if (!['text', 'json', 'sarif'].includes(format)) throw new Error('invalid --format');
    if (!['error', 'warning', 'note'].includes(failOn)) throw new Error('invalid --fail-on');
    const config = (values.config ? JSON.parse(readFileSync(values.config, 'utf8')) : {}) as LintOptions & { suppressions?: Suppression[] };
    const files = collect(positionals.length ? positionals : ['.github/workflows']);
    const findings = files.flatMap((f) => lintWorkflow(relative(process.cwd(), f).split(sep).join('/') || f, readFileSync(f, 'utf8'), config));
    const result = applySuppressions(findings, config.suppressions, now);
    io.out(format === 'json' ? formatJson(result) : format === 'sarif' ? formatSarif(result) : formatText(result));
    if (values['dry-run']) return 0;
    return result.findings.some((f) => atLeast(f.severity, failOn)) ? 1 : 0;
  } catch (e) {
    io.err(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    return 2;
  }
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
if (isMain) process.exitCode = main(process.argv.slice(2));
