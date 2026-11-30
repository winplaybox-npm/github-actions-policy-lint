export type Severity = 'error' | 'warning' | 'note';
/** policy: a hardening/consistency recommendation. risk: a pattern known to enable attacks in some configurations. Neither guarantees exploitability. */
export type RuleKind = 'policy' | 'risk';

export interface Finding {
  ruleId: string;
  severity: Severity;
  kind: RuleKind;
  file: string;
  line: number;
  column: number;
  job?: string;
  message: string;
}

export interface Located {
  line: number;
  column: number;
}

/** Read-only view of a parsed workflow handed to rules. */
export interface WorkflowView {
  file: string;
  data: Record<string, unknown>;
  /** Location of a node by path (e.g. ['jobs', 'build', 'steps', 0, 'uses']); falls back to the nearest parent. */
  locate(path: readonly (string | number)[]): Located;
}

export interface RuleContext {
  options: LintOptions;
  report(f: { path: readonly (string | number)[]; message: string; job?: string }): void;
}

export interface Rule {
  id: string;
  kind: RuleKind;
  defaultSeverity: Severity;
  description: string;
  check(wf: WorkflowView, ctx: RuleContext): void;
}

export interface LintOptions {
  /** Glob-like owner/repo patterns allowed without SHA pinning, e.g. ['actions/*', 'my-org/*']. Default []. */
  allowUnpinned?: readonly string[];
  /** Override severities or disable rules: { 'missing-concurrency': 'off' }. */
  severity?: Readonly<Record<string, Severity | 'off'>>;
  customRules?: readonly Rule[];
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const SHA = /^[0-9a-f]{40}$/;

function jobs(wf: WorkflowView): [string, Record<string, unknown>][] {
  return isObj(wf.data.jobs) ? Object.entries(wf.data.jobs).filter((e): e is [string, Record<string, unknown>] => isObj(e[1])) : [];
}
function steps(job: Record<string, unknown>): Record<string, unknown>[] {
  return Array.isArray(job.steps) ? job.steps.map((s) => (isObj(s) ? s : {})) : [];
}
function triggers(wf: WorkflowView): string[] {
  const on = wf.data.on ?? wf.data.true; // YAML 1.1 parsers may turn `on` into true
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.filter((x): x is string => typeof x === 'string');
  return isObj(on) ? Object.keys(on) : [];
}
const ownerMatch = (pattern: string, ref: string) => new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^@]*')}$`, 'i').test(ref);

export const unpinnedAction: Rule = {
  id: 'unpinned-action',
  kind: 'risk',
  defaultSeverity: 'warning',
  description: 'Third-party actions and Docker images should be pinned to a full commit SHA / image digest.',
  check(wf, ctx) {
    const visit = (uses: unknown, path: (string | number)[], job: string) => {
      if (typeof uses !== 'string' || uses.startsWith('./')) return;
      if (uses.startsWith('docker://')) {
        if (!/@sha256:[0-9a-f]{64}$/.test(uses)) ctx.report({ path, job, message: `Docker image "${uses}" is not pinned to a sha256 digest` });
        return;
      }
      const at = uses.lastIndexOf('@');
      const name = at > 0 ? uses.slice(0, at) : uses;
      const ref = at > 0 ? uses.slice(at + 1) : '';
      if (SHA.test(ref)) return;
      if ((ctx.options.allowUnpinned ?? []).some((p) => ownerMatch(p, name))) return;
      ctx.report({ path, job, message: `"${uses}" is not pinned to a full-length commit SHA${ref ? ` (ref "${ref}" can be moved)` : ''}` });
    };
    for (const [id, job] of jobs(wf)) {
      if (job.uses !== undefined) visit(job.uses, ['jobs', id, 'uses'], id);
      steps(job).forEach((s, i) => visit(s.uses, ['jobs', id, 'steps', i, 'uses'], id));
    }
  },
};

const isWriteAll = (p: unknown) => p === 'write-all' || (isObj(p) && Object.values(p).some((v) => v === 'write'));

export const excessivePermissions: Rule = {
  id: 'excessive-permissions',
  kind: 'policy',
  defaultSeverity: 'warning',
  description: 'Use least-privilege GITHUB_TOKEN permissions: read-only at workflow level, grant writes per job.',
  check(wf, ctx) {
    const top = wf.data.permissions;
    if (top === 'write-all') ctx.report({ path: ['permissions'], message: 'workflow grants write-all permissions to every job' });
    else if (isWriteAll(top)) ctx.report({ path: ['permissions'], message: `workflow-level write scopes (${Object.entries(top as object).filter(([, v]) => v === 'write').map(([k]) => k).join(', ')}) apply to every job; grant them per job instead` });
    for (const [id, job] of jobs(wf)) if (job.permissions === 'write-all') ctx.report({ path: ['jobs', id, 'permissions'], job: id, message: `job "${id}" grants write-all permissions` });
  },
};

export const missingPermissions: Rule = {
  id: 'missing-permissions',
  kind: 'policy',
  defaultSeverity: 'warning',
  description: 'Declare permissions explicitly; otherwise the repository/org default token permissions apply.',
  check(wf, ctx) {
    if (wf.data.permissions !== undefined) return;
    for (const [id, job] of jobs(wf)) if (job.permissions === undefined && job.uses === undefined) ctx.report({ path: ['jobs', id], job: id, message: `job "${id}" has no permissions block and the workflow has none either` });
  },
};

export const missingConcurrency: Rule = {
  id: 'missing-concurrency',
  kind: 'policy',
  defaultSeverity: 'note',
  description: 'Workflows triggered by push/pull_request should define concurrency to cancel superseded runs.',
  check(wf, ctx) {
    if (wf.data.concurrency !== undefined) return;
    if (!triggers(wf).some((t) => t === 'push' || t === 'pull_request' || t === 'pull_request_target')) return;
    if (jobs(wf).length > 0 && jobs(wf).every(([, j]) => j.concurrency !== undefined)) return;
    ctx.report({ path: [wf.data.on !== undefined ? 'on' : 'jobs'], message: 'no concurrency group; superseded runs keep running (and deployments may race)' });
  },
};

const UNTRUSTED = /\$\{\{[^}]*?\b(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|pages\.[^}\s]*\.page_name|commits\.[^}\s]*\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))|workflow_run\.(head_branch|head_commit\.message|display_title))|github\.head_ref)\b[^}]*\}\}/;

export const scriptInjection: Rule = {
  id: 'script-injection',
  kind: 'risk',
  defaultSeverity: 'error',
  description: 'Untrusted event data interpolated into run: or github-script code can inject commands. Pass it through env: instead.',
  check(wf, ctx) {
    for (const [id, job] of jobs(wf)) {
      steps(job).forEach((s, i) => {
        if (typeof s.run === 'string' && UNTRUSTED.test(s.run)) ctx.report({ path: ['jobs', id, 'steps', i, 'run'], job: id, message: `run script interpolates untrusted input ${UNTRUSTED.exec(s.run)?.[1]}` });
        const w = s.with;
        if (typeof s.uses === 'string' && s.uses.startsWith('actions/github-script') && isObj(w) && typeof w.script === 'string' && UNTRUSTED.test(w.script)) {
          ctx.report({ path: ['jobs', id, 'steps', i, 'with', 'script'], job: id, message: `github-script interpolates untrusted input ${UNTRUSTED.exec(w.script)?.[1]}` });
        }
      });
    }
  },
};

const PR_HEAD = /github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(sha|branch)|refs\/pull\//;

export const dangerousTrigger: Rule = {
  id: 'dangerous-trigger',
  kind: 'risk',
  defaultSeverity: 'error',
  description: 'pull_request_target/workflow_run run with secrets and write tokens; checking out untrusted PR code there is dangerous.',
  check(wf, ctx) {
    const t = triggers(wf).filter((x) => x === 'pull_request_target' || x === 'workflow_run');
    if (t.length === 0) return;
    let flagged = false;
    for (const [id, job] of jobs(wf)) {
      steps(job).forEach((s, i) => {
        const w = isObj(s.with) ? s.with : {};
        if (typeof s.uses === 'string' && s.uses.startsWith('actions/checkout') && typeof w.ref === 'string' && PR_HEAD.test(w.ref)) {
          flagged = true;
          ctx.report({ path: ['jobs', id, 'steps', i, 'with', 'ref'], job: id, message: `${t.join('/')} workflow checks out untrusted pull request code (${w.ref}) in a privileged context` });
        }
      });
    }
    if (!flagged) ctx.report({ path: ['on'], message: `${t.join('/')} runs with repository secrets; make sure no untrusted code or input is executed (severity lowered: no PR checkout found)` });
  },
};

export const BUILTIN_RULES: readonly Rule[] = [unpinnedAction, excessivePermissions, missingPermissions, missingConcurrency, scriptInjection, dangerousTrigger];
