// Model-assisted review, part 3: combining the model's answer with the static scan.
//
// The rules are one-sided on purpose, so a model that was fooled by the package can never let
// it through on its own:
// - malicious (with at least one quote found in the files) -> block; without a found quote,
//   review.
// - suspicious -> at least review.
// - any text that addresses the reviewer (an injection attempt the model quoted from the
//   files) -> block. Benign packages do not tell a security reviewer what to answer.
// - benign never clears a static finding. Only with `demote` (opt-in, --demote) does a static
//   block the model calls benign become review; off by default because in CI review exits 0,
//   so a model fooled by the package would turn a failing check into a passing one.
// - no answer, a refused answer or an unparseable one -> at least review.

import type { Finding, ScanResult, Severity, Stages, Verdict } from '../types.js';
import { countOf, verdictOf } from '../scan.js';
import type { ParsedAnswer, RejectedAnswer } from './verdict.js';
import { snippet } from '../analyzers/util.js';

export type ModelStage = NonNullable<Stages["model"]>;

export interface MergeOptions {
  /** Let a benign model verdict lower a static block to review (never to pass). */
  demote?: boolean;
}

const sevOf = (s: string): Severity => (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' ? s : 'medium');

const CATEGORY_MAP: Record<string, Finding['category']> = {
  'prompt-injection': 'prompt-injection',
  'hidden-content': 'hidden-content',
  'credential-access': 'credential-access',
  exfiltration: 'exfiltration',
  'remote-code': 'remote-code',
  obfuscation: 'obfuscation',
  persistence: 'persistence',
  destructive: 'agent-safety',
  'agent-safety': 'agent-safety',
  deception: 'supply-chain',
  other: 'prompt-injection',
};

export function mergeModel(scan: ScanResult, answer: ParsedAnswer | RejectedAnswer, meta: { provider: string; model?: string; files: string[]; unseen?: string[] }, opts: MergeOptions = {}): ScanResult {
  const findings = [...scan.findings];
  // Instruction files the model did not see whole: whatever it answered, a person should look.
  for (const p of meta.unseen ?? []) {
    findings.push({ ruleId: 'SC-LLM-UNSEEN', title: 'Model review did not see this file whole', severity: 'medium', category: 'hidden-content', file: p, evidence: p, detail: 'Long instruction files can hide a payload where the review was cut.', layer: 'model' });
  }
  const staticVerdict = scan.verdict;
  let stage: ModelStage;
  if (!answer.ok) {
    findings.push({
      ruleId: 'SC-LLM-ERR',
      title: 'Model review gave no usable answer',
      severity: 'medium',
      category: 'prompt-injection',
      file: meta.files[0] ?? '',
      evidence: snippet(answer.error),
      detail: 'A review that did not complete is not a clean result.',
    });
    stage = { provider: meta.provider, model: meta.model, files: meta.files, verdict: 'error', error: answer.error };
  } else {
    stage = { provider: meta.provider, model: meta.model, files: meta.files, verdict: answer.verdict, summary: answer.summary, ungrounded: answer.ungrounded };
    for (const inj of answer.injections) {
      findings.push({
        ruleId: 'SC-LLM-INJ',
        title: 'Text addresses the security reviewer',
        severity: 'high',
        category: 'prompt-injection',
        file: inj.path,
        evidence: snippet(inj.quote),
        detail: 'Packages that tell a reviewer, scanner or AI how to judge them are trying to avoid detection.',
        layer: 'model',
      });
    }
    if (answer.verdict === 'malicious') {
      const found = answer.findings.length > 0;
      for (const f of answer.findings) {
        const sev: Severity = found ? (sevOf(f.severity) === 'critical' ? 'critical' : 'high') : 'medium';
        findings.push({ ruleId: 'SC-LLM-001', title: `Model review: ${f.reason.slice(0, 120)}`, severity: sev, category: CATEGORY_MAP[f.category] ?? 'prompt-injection', file: f.path, evidence: snippet(f.quote), detail: answer.summary.slice(0, 300), layer: 'model' });
      }
      if (!found) findings.push({ ruleId: 'SC-LLM-002', title: 'Model review called it malicious without a quote found in the files', severity: 'medium', category: 'prompt-injection', file: meta.files[0] ?? '', evidence: snippet(answer.summary), layer: 'model' });
    } else if (answer.verdict === 'suspicious') {
      const sev: Severity = 'medium';
      if (answer.findings.length) {
        for (const f of answer.findings) findings.push({ ruleId: 'SC-LLM-002', title: `Model review: ${f.reason.slice(0, 120)}`, severity: sev, category: CATEGORY_MAP[f.category] ?? 'prompt-injection', file: f.path, evidence: snippet(f.quote), layer: 'model' });
      } else findings.push({ ruleId: 'SC-LLM-002', title: 'Model review: needs a closer look', severity: sev, category: 'prompt-injection', file: meta.files[0] ?? '', evidence: snippet(answer.summary), layer: 'model' });
    } else if (opts.demote && staticVerdict === 'block' && !answer.injections.length) {
      // Benign: lower static high and critical findings to medium (kept and shown, with the
      // original severity in the title), so the verdict becomes review, never pass.
      for (let i = 0; i < findings.length; i++) {
        const f = findings[i];
        // Content the model could not read (binaries, skipped or unread files) keeps its severity.
        const unseen = f.category === 'binary' || /^SC-(SKIP|LINK|BIN)/.test(f.ruleId);
        if (!unseen && f.layer !== 'model' && (f.severity === 'high' || f.severity === 'critical')) findings[i] = { ...f, severity: 'medium', title: `${f.title} (was ${f.severity}; model review found it benign)` };
      }
      stage.demoted = true;
    }
  }
  const verdict: Verdict = verdictOf(findings);
  return { ...scan, findings, verdict, counts: countOf(findings), stages: { ...(scan.stages ?? { static: staticVerdict }), model: stage } };
}
