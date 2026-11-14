import {
  CorpusEntry,
  InspectRequest,
  InspectResponse,
  MetricsSummary,
  ReviewEventRequest,
  RiskProfile,
  RuleStat,
  SecurityEvent,
} from '../types';

async function fetchJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  });
  if (!res.ok) {
    const errorText = await res.text();
    throw new Error(`API Error ${res.status}: ${errorText || res.statusText}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Inspect
  inspect: (req: InspectRequest) =>
    fetchJson<InspectResponse>('/v1/inspect', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  // Health
  health: () =>
    fetchJson<{ status: string; active_profile: string; vector_count: number }>('/v1/health'),

  // Metrics
  getMetrics: () => fetchJson<MetricsSummary>('/api/metrics'),

  // Events
  getEvents: (params?: {
    limit?: number;
    offset?: number;
    verdict?: string;
    category?: string;
    flagged?: boolean;
    search?: string;
  }) => {
    const q = new URLSearchParams();
    if (params?.limit) q.set('limit', String(params.limit));
    if (params?.offset) q.set('offset', String(params.offset));
    if (params?.verdict) q.set('verdict', params.verdict);
    if (params?.category) q.set('category', params.category);
    if (params?.flagged !== undefined) q.set('flagged', String(params.flagged));
    if (params?.search) q.set('search', params.search);
    return fetchJson<{ events: SecurityEvent[]; total: number }>(`/api/events?${q.toString()}`);
  },

  // Review & False-Positive Refinement
  reviewEvent: (id: string, req: ReviewEventRequest) => {
    const payload: ReviewEventRequest = {
      review_status: req.review_status,
      ...(req.notes !== undefined && { notes: req.notes }),
      ...(req.mute_rule_id !== undefined && { mute_rule_id: req.mute_rule_id }),
      ...(req.add_vector_anchor !== undefined && { add_vector_anchor: req.add_vector_anchor }),
    };
    return fetchJson<{ success: boolean; event: SecurityEvent }>(`/api/events/${id}/review`, {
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
    fetchJson<RiskProfile>(`/api/profiles/${id}`, {
      method: 'PUT',
      body: JSON.stringify(profile),
    }),
  activateProfile: (id: string) =>
    fetchJson<{ success: boolean; active_profile: string }>(`/api/profiles/${id}/activate`, {
      method: 'POST',
    }),
  deleteProfile: (id: string) =>
    fetchJson<{ success: boolean }>(`/api/profiles/${id}`, { method: 'DELETE' }),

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
    fetchJson<{ success: boolean }>(`/api/corpus/${id}`, { method: 'DELETE' }),

  // Rule Stats
  getRuleStats: () => fetchJson<RuleStat[]>('/api/rule-stats'),
};
