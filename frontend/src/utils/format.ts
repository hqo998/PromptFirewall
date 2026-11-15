import { SecurityEvent, ThreatCategory } from '../types';

export const ATTACK_CATEGORIES: ThreatCategory[] = [
  'instruction_override',
  'system_prompt_spoofing',
  'sql_injection',
  'xss',
  'log4shell',
  'command_injection',
  'obfuscation_evasion',
  'data_flood',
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
  benign: 'Benign',
};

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
