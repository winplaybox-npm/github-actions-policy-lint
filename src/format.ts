import type { LintResult } from './lint.js';
import { BUILTIN_RULES, type Rule } from './rules.js';

export function formatText(r: LintResult): string {
  const lines = r.findings.map((f) => `${f.file}:${f.line}:${f.column}  ${f.severity.padEnd(7)} ${f.ruleId} [${f.kind}]  ${f.message}`);
  for (const s of r.expiredSuppressions) lines.push(`warning: suppression for ${s.rule} expired on ${s.expires}: ${s.reason}`);
  const c = (s: string) => r.findings.filter((f) => f.severity === s).length;
  lines.push(`${r.findings.length} finding(s): ${c('error')} error, ${c('warning')} warning, ${c('note')} note; ${r.suppressed.length} suppressed`);
  return lines.join('\n') + '\n';
}

export const formatJson = (r: LintResult) => JSON.stringify({ version: 1, ...r }, null, 2) + '\n';

export function formatSarif(r: LintResult, rules: readonly Rule[] = BUILTIN_RULES, version = '0.1.0'): string {
  const ids = [...new Set([...rules.map((x) => x.id), 'parse-error', ...r.findings.map((f) => f.ruleId)])];
  const byId = new Map(rules.map((x) => [x.id, x]));
  return (
    JSON.stringify(
      {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'github-actions-policy-lint',
                version,
                informationUri: 'https://github.com/winplaybox-npm/github-actions-policy-lint',
                rules: ids.map((id) => ({
                  id,
                  shortDescription: { text: byId.get(id)?.description ?? (id === 'parse-error' ? 'Workflow file could not be parsed.' : id) },
                  helpUri: `https://github.com/winplaybox-npm/github-actions-policy-lint#${id}`,
                  properties: { tags: [byId.get(id)?.kind ?? 'policy', 'github-actions'] },
                })),
              },
            },
            results: r.findings.map((f) => ({
              ruleId: f.ruleId,
              ruleIndex: ids.indexOf(f.ruleId),
              level: f.severity,
              message: { text: f.message },
              locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: f.column } } }],
            })),
          },
        ],
      },
      null,
      2,
    ) + '\n'
  );
}
