import { PromptCategory, SecurityEvent, ThreatCategory, Verdict } from '../types';

export type SortDir = 'asc' | 'desc';
export type EventSortField =
  | 'created_at'
  | 'verdict'
  | 'risk_score'
  | 'length'
  | 'primary_category'
  | 'prompt_category'
  | 'review_status';

export const PROMPT_CATEGORIES: PromptCategory[] = [
  'input',
  'user',
  'system',
  'output',
  'tool',
  'mcp',
  'assistant',
];

export const PROMPT_CATEGORY_LABELS: Record<PromptCategory, string> = {
  input: 'Input',
  user: 'User',
  system: 'System',
  output: 'Output',
  tool: 'Tool',
  mcp: 'MCP',
  assistant: 'Assistant',
};

export function formatPromptCategory(cat?: PromptCategory | string): string {
  const key = (cat || 'input').toLowerCase() as PromptCategory;
  return PROMPT_CATEGORY_LABELS[key] ?? key.replace(/_/g, ' ');
}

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
  'restricted_topic',
  'off_topic',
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
  restricted_topic: 'Restricted Topic',
  off_topic: 'Off-Topic',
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
  return Boolean(ev.flagged_for_review);
}

export function isEventPendingReview(ev: SecurityEvent): boolean {
  const isPending = ev.review_status === 'pending' || ev.review_status === 'unreviewed';
  return isEventFlagged(ev) && isPending;
}

export function compareEvents(
  a: SecurityEvent,
  b: SecurityEvent,
  field: EventSortField,
  sortDir: SortDir,
): number {
  const dir = sortDir === 'asc' ? 1 : -1;
  switch (field) {
    case 'verdict':
      return a.verdict.localeCompare(b.verdict) * dir;
    case 'risk_score':
      return ((a.risk_score ?? 0) - (b.risk_score ?? 0)) * dir;
    case 'length':
      return ((a.raw_prompt?.length ?? 0) - (b.raw_prompt?.length ?? 0)) * dir;
    case 'primary_category':
      return a.primary_category.localeCompare(b.primary_category) * dir;
    case 'prompt_category':
      return (a.prompt_category || 'input').localeCompare(b.prompt_category || 'input') * dir;
    case 'review_status':
      return a.review_status.localeCompare(b.review_status) * dir;
    case 'created_at':
    default:
      return a.created_at.localeCompare(b.created_at) * dir;
  }
}

export function matchesEventSearch(ev: SecurityEvent, query: string): boolean {
  if (!query) return true;
  const haystack = [
    ev.id,
    ev.raw_prompt,
    ev.verdict,
    ev.primary_category,
    ev.prompt_category ?? 'input',
    ev.review_status,
    ev.review_notes ?? '',
    ev.profile_name,
    ...(ev.matched_signals?.map((s) => `${s.rule_id} ${s.description}`) ?? []),
  ]
    .join(' ')
    .toLowerCase();
  return haystack.includes(query);
}

export function matchesMinuteBucket(eventIso?: string, bucketIso?: string | null): boolean {
  if (!bucketIso) return true;
  if (!eventIso) return false;
  const evMs = Date.parse(eventIso);
  const bMs = Date.parse(bucketIso);
  if (!Number.isNaN(evMs) && !Number.isNaN(bMs)) {
    return Math.floor(evMs / 60000) === Math.floor(bMs / 60000);
  }
  return eventIso.slice(0, 16) === bucketIso.slice(0, 16);
}

function triggerFileDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function escapeCsvCell(value: string | number | undefined | null): string {
  let str = String(value ?? '');
  if (/^\s*[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

export function exportEventsAsJson(events: SecurityEvent[], filenamePrefix = 'firewall-events'): void {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const blob = new Blob([JSON.stringify(events, null, 2)], { type: 'application/json' });
  triggerFileDownload(blob, `${filenamePrefix}-${stamp}.json`);
}

export function exportEventsAsCsv(events: SecurityEvent[], filenamePrefix = 'firewall-events'): void {
  const headers = [
    'id',
    'created_at',
    'verdict',
    'prompt_category',
    'primary_category',
    'risk_score',
    'confidence',
    'latency_ms',
    'profile_name',
    'review_status',
    'matched_rules',
    'raw_prompt',
  ];
  const rows = events.map((ev) => [
    ev.id,
    ev.created_at,
    ev.verdict,
    ev.prompt_category ?? 'input',
    ev.primary_category,
    (ev.risk_score ?? 0).toFixed(4),
    (ev.confidence ?? 0).toFixed(4),
    (ev.latency_ms ?? 0).toFixed(2),
    ev.profile_name,
    ev.review_status,
    (ev.matched_signals ?? []).map((s) => s.rule_id).join(';'),
    ev.raw_prompt,
  ]);
  const csv = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((row) => row.map(escapeCsvCell).join(',')),
  ].join('\n');
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  triggerFileDownload(blob, `${filenamePrefix}-${stamp}.csv`);
}
