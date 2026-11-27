import {
  AuthSessionStatus,
  CorpusEntry,
  InspectRequest,
  InspectResponse,
  MetricsSummary,
  OutputInspectRequest,
  OutputInspectResponse,
  ReviewEventRequest,
  RiskProfile,
  RuleStat,
  RuntimeSettingsPatch,
  RuntimeSettingsView,
  SecurityEvent,
  SessionsResponse,
  Topic,
  TopicImportResponse,
  TopicKind,
  TopicPayload,
  TopicTestRequest,
  TopicTestResponse,
  UpstreamProbeResult,
} from '../types';

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

async function fetchJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
    headers: { 'Content-Type': 'application/json', ...options?.headers },
  });
  if (!res.ok) {
    if (res.status === 401 && url !== '/api/auth/login' && unauthorizedHandler) {
      unauthorizedHandler();
    }
    const errorText = await res.text();
    let msg = errorText || res.statusText;
    try {
      const parsed = JSON.parse(errorText) as { error?: string };
      if (parsed?.error) msg = parsed.error;
    } catch {
      // Keep raw text
    }
    throw new Error(`API Error ${res.status}: ${msg}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Auth Session
  getAuthSession: () => fetchJson<AuthSessionStatus>('/api/auth/session'),
  login: (adminKey: string) =>
    fetchJson<{ authenticated: boolean; auth_required: boolean }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ admin_key: adminKey }),
    }),
  logout: () =>
    fetchJson<{ authenticated: boolean }>('/api/auth/logout', {
      method: 'POST',
    }),
  // Inspect
  inspect: (req: InspectRequest) =>
    fetchJson<InspectResponse>('/v1/inspect', {
      method: 'POST',
      body: JSON.stringify(req),
    }),
  inspectOutput: (req: OutputInspectRequest) =>
    fetchJson<OutputInspectResponse>('/v1/inspect/output', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  // Health
  health: () =>
    fetchJson<{ status: string; active_profile: string; vector_count: number }>('/v1/health'),

  // Metrics
  getMetrics: async (): Promise<MetricsSummary> => {
    const raw = await fetchJson<{
      total_requests: number;
      blocked_requests: number;
      redacted_requests?: number;
      block_rate: number;
      flagged_for_review_count: number;
      avg_latency_ms: number;
      p95_latency_ms: number;
      category_stats: Record<string, { count: number; blocked: number; block_rate: number }>;
      timeline: Array<{ timestamp: string; passed: number; blocked: number }>;
    }>('/api/metrics');
    const category_stats = Object.fromEntries(
      Object.entries(raw.category_stats ?? {}).map(([cat, m]) => [
        cat,
        { count: m.count, blocked: m.blocked, block_rate: m.block_rate * 100 },
      ])
    ) as MetricsSummary['category_stats'];
    const redacted = raw.redacted_requests ?? 0;
    return {
      total_inspections: raw.total_requests,
      passed_count: Math.max(0, raw.total_requests - raw.blocked_requests - redacted),
      redacted_count: redacted,
      blocked_count: raw.blocked_requests,
      block_rate_pct: raw.block_rate * 100,
      review_queue_count: raw.flagged_for_review_count,
      avg_latency_ms: raw.avg_latency_ms,
      p95_latency_ms: raw.p95_latency_ms,
      category_stats,
      timeline: raw.timeline ?? [],
    };
  },

  // Events
  getEvents: (params?: {
    limit?: number;
    offset?: number;
    verdict?: string;
    category?: string;
    prompt_category?: string;
    flagged?: boolean;
    search?: string;
    review_status?: string;
    start_time?: string;
    end_time?: string;
    rule_id?: string;
    severity?: string;
    sort_by?: string;
    sort_dir?: string;
  }) => {
    const q = new URLSearchParams();
    if (params?.limit !== undefined) q.set('limit', String(params.limit));
    if (params?.offset !== undefined) q.set('offset', String(params.offset));
    if (params?.verdict) q.set('verdict', params.verdict);
    if (params?.category) q.set('category', params.category);
    if (params?.prompt_category) q.set('prompt_category', params.prompt_category);
    if (params?.flagged !== undefined) q.set('flagged', String(params.flagged));
    if (params?.search) q.set('search', params.search);
    if (params?.review_status) q.set('review_status', params.review_status);
    if (params?.start_time) q.set('start_time', params.start_time);
    if (params?.end_time) q.set('end_time', params.end_time);
    if (params?.rule_id) q.set('rule_id', params.rule_id);
    if (params?.severity) q.set('severity', params.severity);
    if (params?.sort_by) q.set('sort_by', params.sort_by);
    if (params?.sort_dir) q.set('sort_dir', params.sort_dir);
    return fetchJson<{ events: SecurityEvent[]; total: number }>(`/api/events?${q.toString()}`);
  },
  getEvent: (id: string) =>
    fetchJson<SecurityEvent>(`/api/events/${encodeURIComponent(id)}`),

  // Review & False-Positive Refinement
  reviewEvent: (id: string, req: ReviewEventRequest) => {
    const payload: ReviewEventRequest = {
      review_status: req.review_status,
      ...(req.notes !== undefined && { notes: req.notes }),
      ...(req.mute_rule_id !== undefined && { mute_rule_id: req.mute_rule_id }),
      ...(req.add_vector_anchor !== undefined && { add_vector_anchor: req.add_vector_anchor }),
      ...(req.adjust_category_weight !== undefined && {
        adjust_category_weight: req.adjust_category_weight,
      }),
      ...(req.add_topic_counter_example !== undefined && {
        add_topic_counter_example: req.add_topic_counter_example,
      }),
      ...(req.add_topic_example !== undefined && {
        add_topic_example: req.add_topic_example,
      }),
    };
    return fetchJson<{
      success: boolean;
      topic_updated?: string | null;
      event: SecurityEvent;
    }>(`/api/events/${encodeURIComponent(id)}/review`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  // Profiles
  getProfiles: () => fetchJson<RiskProfile[]>('/api/profiles'),
  createProfile: (profile: Partial<RiskProfile>) =>
    fetchJson<RiskProfile>('/api/profiles', {
      method: 'POST',
      body: JSON.stringify(profile),
    }),
  updateProfile: (id: string, profile: Partial<RiskProfile>) =>
    fetchJson<RiskProfile>(`/api/profiles/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(profile),
    }),
  activateProfile: (id: string) =>
    fetchJson<{ success: boolean; active_profile: string }>(
      `/api/profiles/${encodeURIComponent(id)}/activate`,
      {
        method: 'POST',
      }
    ),
  deleteProfile: (id: string) =>
    fetchJson<{ success: boolean }>(`/api/profiles/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Corpus
  getCorpus: (params?: { polarity?: string; category?: string; search?: string }) => {
    const q = new URLSearchParams();
    if (params?.polarity) q.set('polarity', params.polarity);
    if (params?.category) q.set('category', params.category);
    if (params?.search) q.set('search', params.search);
    return fetchJson<{ entries: CorpusEntry[]; total: number }>(`/api/corpus?${q.toString()}`);
  },
  addCorpusEntry: (entry: { text: string; category: string; polarity: 'malicious' | 'benign' }) =>
    fetchJson<CorpusEntry>('/v1/corpus', {
      method: 'POST',
      body: JSON.stringify(entry),
    }),
  deleteCorpusEntry: (id: string) =>
    fetchJson<{ success: boolean }>(`/api/corpus/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Rule Stats
  getRuleStats: () => fetchJson<RuleStat[]>('/api/rule-stats'),

  // Runtime Settings
  getSettings: () => fetchJson<RuntimeSettingsView>('/api/settings'),
  updateSettings: (patch: RuntimeSettingsPatch) =>
    fetchJson<RuntimeSettingsView>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),
  resetSettings: () =>
    fetchJson<RuntimeSettingsView>('/api/settings/reset', {
      method: 'POST',
    }),
  testUpstream: () =>
    fetchJson<UpstreamProbeResult>('/api/settings/test-upstream', {
      method: 'POST',
    }),
  testJudge: () =>
    fetchJson<UpstreamProbeResult>('/api/settings/test-judge', {
      method: 'POST',
    }),

  // Multi-turn Sessions
  getSessions: () => fetchJson<SessionsResponse>('/api/sessions'),
  resetSession: (actorKey: string) =>
    fetchJson<{ success: boolean; actor_key: string }>(
      `/api/sessions/${encodeURIComponent(actorKey)}`,
      { method: 'DELETE' }
    ),
  clearSessions: () =>
    fetchJson<{ success: boolean; cleared: number }>('/api/sessions', {
      method: 'DELETE',
    }),

  // Topic Policies (Allowlists & Blocklists)
  getTopics: (params?: { kind?: TopicKind; search?: string }) => {
    const qs = new URLSearchParams();
    if (params?.kind) qs.set('kind', params.kind);
    if (params?.search) qs.set('search', params.search);
    const query = qs.toString();
    return fetchJson<Topic[]>(query ? `/api/topics?${query}` : '/api/topics');
  },
  getTopic: (id: string) => fetchJson<Topic>(`/api/topics/${encodeURIComponent(id)}`),
  createTopic: (payload: TopicPayload) =>
    fetchJson<Topic>('/api/topics', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateTopic: (id: string, payload: TopicPayload) =>
    fetchJson<Topic>(`/api/topics/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteTopic: (id: string) =>
    fetchJson<{ success: boolean; id: string }>(`/api/topics/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  cloneTopic: (id: string, opts?: { name?: string; slug?: string }) =>
    fetchJson<Topic>(`/api/topics/${encodeURIComponent(id)}/clone`, {
      method: 'POST',
      body: JSON.stringify(opts ?? {}),
    }),
  testTopics: (payload: TopicTestRequest) =>
    fetchJson<TopicTestResponse>('/api/topics/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  importTopics: (payload: { jsonl?: string; topics?: TopicPayload[]; overwrite?: boolean }) =>
    fetchJson<TopicImportResponse>('/api/topics/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  exportTopics: async () => {
    const res = await fetch('/api/topics/export', { credentials: 'same-origin' });
    if (!res.ok) {
      if (res.status === 401 && unauthorizedHandler) {
        unauthorizedHandler();
      }
      throw new Error(`Export failed (${res.status})`);
    }
    return res.text();
  },
};
