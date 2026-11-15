import { SecurityEvent, ThreatCategory, Verdict } from '../types';

export const ATTACK_CATEGORIES: ThreatCategory[] = [
  'instruction_override',
  'system_prompt_spoofing',
  'sql_injection',
  'xss',
  'log4shell',
  'command_injection',
  'obfuscation_evasion',
  'data_flood',
  'mcp_tool_abuse',
  'memory_poisoning',
  'data_exfiltration',
  'pii_secrets',
];

export const ALL_CATEGORIES: ThreatCategory[] = [...ATTACK_CATEGORIES, 'benign'];

export const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  instruction_override: 'Instruction Override',
  system_prompt_spoofing: 'System Prompt Spoofing',
  sql_injection: 'SQL Injection',
  xss: 'Cross-Site Scripting',
  log4shell: 'Log4Shell / JNDI',
  command_injection: 'Command Injection',
  obfuscation_evasion: 'Obfuscation & Evasion',
  data_flood: 'Data Flood',
  mcp_tool_abuse: 'MCP / Tool Abuse',
  memory_poisoning: 'Memory Poisoning',
  data_exfiltration: 'Data Exfiltration',
  pii_secrets: 'PII & Secrets (DLP)',
  benign: 'Benign',
};

export function verdictTagClass(verdict: Verdict | string): string {
  if (verdict === 'PASSED') return 'tag-pass';
  if (verdict === 'REDACTED') return 'tag-warn';
  return 'tag-block';
}

export function formatCategory(cat: ThreatCategory | string): string {
  return CATEGORY_LABELS[cat as ThreatCategory] ?? cat.replace(/_/g, ' ');
}

export function formatTime(isoString?: string): string {
  if (!isoString) return '—';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatDate(isoString?: string): string {
  if (!isoString) return '—';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleDateString();
}

export function isEventFlagged(ev: SecurityEvent): boolean {
  return Boolean(ev.flagged_for_review) || (ev.raw_prompt?.length ?? 0) > 500;
}

export function isEventPendingReview(ev: SecurityEvent): boolean {
  const isPending = ev.review_status === 'pending' || ev.review_status === 'unreviewed';
  return isEventFlagged(ev) && isPending;
}
