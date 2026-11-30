import { isMap, isSeq, LineCounter, parseDocument, type Node } from 'yaml';
import { BUILTIN_RULES, type Finding, type LintOptions, type Rule, type Severity, type WorkflowView } from './rules.js';

export interface Suppression {
  rule: string;
  /** Glob on the workflow path (`*`, `**`). Default: any file. */
  file?: string;
  job?: string;
  reason: string;
  /** YYYY-MM-DD; expired suppressions stop applying and are reported. */
  expires?: string;
}

export interface LintResult {
  findings: Finding[];
  suppressed: { finding: Finding; suppression: Suppression }[];
  expiredSuppressions: Suppression[];
}

export function globToRegExp(glob: string): RegExp {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i] as string;
    if (c === '*' && glob[i + 1] === '*') {
      i += glob[i + 2] === '/' ? 2 : 1;
      re += '(?:.*/)?';
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

const SEVERITY_RANK: Record<Severity, number> = { error: 3, warning: 2, note: 1 };
export const atLeast = (s: Severity, t: Severity) => SEVERITY_RANK[s] >= SEVERITY_RANK[t];

/** Lint one workflow's YAML text. Never executes anything; expressions are only pattern-matched. */
export function lintWorkflow(file: string, source: string, options: LintOptions = {}): Finding[] {
  const lc = new LineCounter();
  const doc = parseDocument(source, { lineCounter: lc, prettyErrors: false, uniqueKeys: true, strict: true });
  const pos = (offset: number) => {
    const p = lc.linePos(offset);
    return { line: p.line, column: p.col };
  };
  if (doc.errors.length > 0) {
    const e = doc.errors[0]!;
    return [{ ruleId: 'parse-error', severity: 'error', kind: 'policy', file, ...pos(e.pos[0]), message: `invalid YAML: ${e.message.split('\n')[0]}` }];
  }
  let data: unknown;
  try {
    data = doc.toJS({ maxAliasCount: 100 });
  } catch (e) {
    return [{ ruleId: 'parse-error', severity: 'error', kind: 'policy', file, line: 1, column: 1, message: `cannot resolve YAML: ${(e as Error).message}` }];
  }
  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    return [{ ruleId: 'parse-error', severity: 'error', kind: 'policy', file, line: 1, column: 1, message: 'workflow must be a mapping' }];
  }
  const view: WorkflowView = {
    file,
    data: data as Record<string, unknown>,
    locate(path) {
      let node: unknown = doc.contents;
      let last = node as Node | null;
      for (const seg of path) {
        if (isMap(node)) {
          const pair = node.items.find((p) => (p.key as { value?: unknown } | null)?.value === seg || (seg === 'on' && (p.key as { value?: unknown } | null)?.value === true));
          if (!pair) break;
          node = pair.value;
          if (pair.key && (pair.key as Node).range) last = pair.key as Node;
          else if (node && (node as Node).range) last = node as Node;
        } else if (isSeq(node) && typeof seg === 'number') {
          node = node.items[seg];
          if (node && (node as Node).range) last = node as Node;
        } else break;
      }
      return last?.range ? pos(last.range[0]) : { line: 1, column: 1 };
    },
  };
  const out: Finding[] = [];
  const rules: Rule[] = [...BUILTIN_RULES, ...(options.customRules ?? [])];
  for (const rule of rules) {
    const sev = options.severity?.[rule.id] ?? rule.defaultSeverity;
    if (sev === 'off') continue;
    rule.check(view, {
      options,
      report: ({ path, message, job }) => out.push({ ruleId: rule.id, severity: sev, kind: rule.kind, file, ...view.locate(path), ...(job !== undefined ? { job } : {}), message }),
    });
  }
  return out.sort((a, b) => a.line - b.line || a.column - b.column || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));
}

export function applySuppressions(findings: Finding[], suppressions: readonly Suppression[] = [], now = new Date()): LintResult {
  const today = now.toISOString().slice(0, 10);
  for (const s of suppressions) {
    if (!s.rule || !s.reason?.trim()) throw new Error('each suppression needs a rule and a reason');
    if (s.expires !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(s.expires)) throw new Error(`invalid suppression expiry "${s.expires}"`);
  }
  const live = suppressions.filter((s) => s.expires === undefined || s.expires >= today);
  const result: LintResult = { findings: [], suppressed: [], expiredSuppressions: suppressions.filter((s) => !live.includes(s)) };
  for (const f of findings) {
    const s = live.find((x) => (x.rule === '*' || x.rule === f.ruleId) && (x.file === undefined || globToRegExp(x.file).test(f.file)) && (x.job === undefined || x.job === f.job));
    if (s) result.suppressed.push({ finding: f, suppression: s });
    else result.findings.push(f);
  }
  return result;
}
