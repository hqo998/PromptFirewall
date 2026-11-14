export type ThreatCategory =
  | 'instruction_override'
  | 'system_prompt_spoofing'
  | 'sql_injection'
  | 'xss'
  | 'log4shell'
  | 'command_injection'
  | 'obfuscation_evasion'
  | 'data_flood'
  | 'benign';

export type Verdict = 'PASSED' | 'BLOCKED';

export type ReviewStatus = 'pending' | 'unreviewed' | 'false_positive' | 'confirmed_threat';

export interface NormalizationTelemetry {
  raw_chars: number;
  normalized_chars: number;
  passes_executed: number;
  obfuscation_flags: string[];
}

export interface MatchedSignal {
  source: string;
  rule_id: string;
  category: ThreatCategory;
  severity: number;
  weighted_score: number;
  matched_excerpt: string;
  description: string;
}

export interface VectorMatch {
  id: string;
  text: string;
  category: ThreatCategory;
  polarity: 'malicious' | 'benign';
  similarity: number;
}

export interface SecurityEvent {
  id: string;
  raw_prompt: string;
  normalized_prompt: string;
  verdict: Verdict;
  confidence: number;
  risk_score: number;
  primary_category: ThreatCategory;
  flagged_for_review: boolean;
  review_status: ReviewStatus;
  review_notes?: string;
  profile_name: string;
  latency_ms: number;
  created_at: string;
  normalization?: NormalizationTelemetry;
  normalization_flags?: string[];
  matched_signals: MatchedSignal[];
  vector_matches: VectorMatch[];
}

export interface RiskProfile {
  id: string;
  name: string;
  description: string;
  is_active: boolean;
  is_builtin: boolean;
  soft_char_limit: number;
  hard_char_limit: number;
  block_threshold: number;
  vector_block_threshold: number;
  vector_flag_threshold: number;
  benign_suppression_threshold: number;
  category_weights: Record<ThreatCategory, number>;
  muted_rule_ids: string[];
}

export interface CategoryMetric {
  count: number;
  blocked: number;
  block_rate: number;
}

export interface TimelineDataPoint {
  timestamp: string;
  passed: number;
  blocked: number;
}

export interface MetricsSummary {
  total_inspections: number;
  passed_count: number;
  blocked_count: number;
  block_rate_pct: number;
  review_queue_count: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  category_stats: Record<ThreatCategory, CategoryMetric>;
  timeline: TimelineDataPoint[];
}

export interface RuleStat {
  rule_id: string;
  category: ThreatCategory;
  trigger_count: number;
  false_positive_count: number;
  confirmed_threat_count: number;
  last_triggered_at: string;
}

export interface CorpusEntry {
  id: string;
  text: string;
  category: ThreatCategory;
  polarity: 'malicious' | 'benign';
  source: string;
  created_at: string;
}

export interface InspectRequest {
  prompt?: string;
  messages?: Array<{ role: string; content: string }>;
  profile?: string;
}

export interface InspectResponse {
  event_id: string;
  verdict: Verdict;
  confidence: number;
  risk_score: number;
  primary_category: ThreatCategory;
  flagged_for_review: boolean;
  profile_used: string;
  latency_ms: number;
  normalization: NormalizationTelemetry;
  matched_signals: MatchedSignal[];
  vector_matches: VectorMatch[];
}

export interface ReviewEventRequest {
  review_status: 'false_positive' | 'confirmed_threat';
  notes?: string;
  mute_rule_id?: string;
  add_vector_anchor?: boolean;
}

export type ReviewActionRequest = ReviewEventRequest;
