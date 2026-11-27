export type ThreatCategory =
  | 'instruction_override'
  | 'system_prompt_spoofing'
  | 'sql_injection'
  | 'xss'
  | 'log4shell'
  | 'command_injection'
  | 'obfuscation_evasion'
  | 'data_flood'
  | 'mcp_tool_abuse'
  | 'memory_poisoning'
  | 'data_exfiltration'
  | 'pii_secrets'
  | 'restricted_topic'
  | 'off_topic'
  | 'benign';

export type TopicKind = 'restricted' | 'allowed';
export type TopicAction = 'block' | 'flag';
export type TopicScope = 'input' | 'output' | 'both';
export type RefusalStyle = 'assistant_message' | 'error403';
export type TopicBand = 'clear' | 'borderline' | 'none';

export interface Topic {
  id: string;
  slug: string;
  name: string;
  kind: TopicKind;
  description: string;
  examples: string[];
  counter_examples: string[];
  keywords: string[];
  threshold: number;
  action: TopicAction;
  scope: TopicScope;
  refusal_message?: string | null;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface TopicPayload {
  id?: string;
  slug?: string;
  name?: string;
  kind?: TopicKind;
  description?: string;
  examples?: string[];
  counter_examples?: string[];
  keywords?: string[];
  threshold?: number;
  action?: TopicAction;
  scope?: TopicScope;
  refusal_message?: string | null;
}

export interface TopicOverride {
  threshold?: number;
  action?: TopicAction;
}

export interface TopicPolicy {
  enabled: boolean;
  restricted_topic_ids: string[];
  allowed_topic_ids: string[];
  off_topic_action: TopicAction;
  allow_small_talk: boolean;
  refusal_style: RefusalStyle;
  off_topic_message: string;
  restricted_message: string;
  judge_enabled: boolean;
  per_topic_overrides: Record<string, TopicOverride>;
}

export interface TopicMatchDetail {
  topic_id: string;
  slug: string;
  name: string;
  kind: TopicKind;
  similarity: number;
  counter_similarity: number;
  threshold: number;
  band: TopicBand;
  matched_by: string;
  suppressed: boolean;
  action: TopicAction;
  judge_verdict?: string | null;
  judge_reason?: string | null;
}

export interface TopicTestRequest {
  text: string;
  profile?: string;
  direction?: TopicScope;
  use_judge?: boolean;
}

export interface TopicTestResponse {
  text: string;
  normalized_text: string;
  obfuscation_flags: string[];
  profile_used: string;
  policy_enabled: boolean;
  direction: TopicScope;
  effective_verdict: Verdict;
  flagged_for_review: boolean;
  primary_category: ThreatCategory;
  refusal_message?: string | null;
  matched_topics: TopicMatchDetail[];
  topic_scores: TopicMatchDetail[];
}

export interface TopicImportResponse {
  imported: number;
  updated: number;
  skipped: number;
  topics: Topic[];
}

export type Verdict = 'PASSED' | 'BLOCKED' | 'REDACTED';

export type PromptCategory =
  | 'input'
  | 'user'
  | 'system'
  | 'output'
  | 'tool'
  | 'mcp'
  | 'assistant';

export type DlpMode = 'off' | 'flag' | 'redact' | 'block';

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
  prompt_category?: PromptCategory | string;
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
  topic_matches?: TopicMatchDetail[];
  refusal_message?: string | null;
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
  dlp_mode?: DlpMode;
  topic_policy?: TopicPolicy;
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
  redacted_count: number;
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
  rule_name: string;
  category: ThreatCategory;
  trigger_count: number;
  false_positive_count: number;
  is_muted: boolean;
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
  dlp_mode?: DlpMode;
  skip_judge?: boolean;
}

export interface InspectResponse {
  event_id: string;
  verdict: Verdict;
  confidence: number;
  risk_score: number;
  primary_category: ThreatCategory;
  prompt_category?: PromptCategory | string;
  flagged_for_review: boolean;
  profile_used: string;
  latency_ms: number;
  normalization: NormalizationTelemetry;
  matched_signals: MatchedSignal[];
  vector_matches: VectorMatch[];
  redacted_prompt?: string | null;
  redacted_messages?: Array<{ role: string; content: string }> | null;
  topic_matches?: TopicMatchDetail[];
  refusal_message?: string | null;
}

export interface OutputInspectRequest {
  text: string;
  profile?: string;
  dlp_mode?: DlpMode;
  system_prompt?: string;
  canary_tokens?: string[];
  skip_judge?: boolean;
}

export interface OutputInspectResponse {
  event_id: string;
  verdict: Verdict;
  risk_score: number;
  primary_category: ThreatCategory;
  prompt_category?: PromptCategory | string;
  flagged_for_review: boolean;
  profile_used: string;
  latency_ms: number;
  redacted_text?: string | null;
  matched_signals: MatchedSignal[];
  topic_matches?: TopicMatchDetail[];
  refusal_message?: string | null;
}

export interface AuthSessionStatus {
  auth_required: boolean;
  authenticated: boolean;
  admin_configured: boolean;
}

export interface ReadOnlySystemInfo {
  host: string;
  port: number;
  database_path: string;
  corpus_path: string;
  classifier_model_id: string;
  embedding_pool_size: number;
  firewall_auth_configured: boolean;
  admin_auth_configured: boolean;
  secret_encryption_configured: boolean;
  event_retention_days: number;
  prompt_storage_mode: string;
}

export interface RuntimeSettingsView {
  inspect_timeout_ms: number;
  enable_session_tracking: boolean;
  session_window_secs: number;
  classifier_enabled: boolean;
  classifier_warmed: boolean;
  classifier_threshold: number;
  classifier_uncertainty_min: number;
  upstream_llm_url: string | null;
  has_upstream_api_key: boolean;
  upstream_llm_api_key_masked: string | null;
  upstream_timeout_ms: number;
  topic_judge_url?: string | null;
  has_topic_judge_api_key: boolean;
  topic_judge_api_key_masked?: string | null;
  topic_judge_model: string;
  topic_judge_timeout_ms: number;
  has_overrides: boolean;
  read_only: ReadOnlySystemInfo;
}

export interface RuntimeSettingsPatch {
  inspect_timeout_ms?: number;
  enable_session_tracking?: boolean;
  session_window_secs?: number;
  enable_classifier?: boolean;
  classifier_threshold?: number;
  classifier_uncertainty_min?: number;
  upstream_llm_url?: string;
  upstream_llm_api_key?: string;
  clear_upstream_api_key?: boolean;
  upstream_timeout_ms?: number;
  topic_judge_url?: string;
  topic_judge_api_key?: string;
  clear_topic_judge_api_key?: boolean;
  topic_judge_model?: string;
  topic_judge_timeout_ms?: number;
}

export interface UpstreamProbeResult {
  ok: boolean;
  status_code?: number;
  target_url?: string;
  latency_ms?: number;
  message: string;
}

export interface ReviewEventRequest {
  review_status: 'false_positive' | 'confirmed_threat';
  notes?: string;
  mute_rule_id?: string;
  add_vector_anchor?: boolean;
  adjust_category_weight?: {
    category: ThreatCategory;
    new_weight: number;
  };
  add_topic_counter_example?: string;
  add_topic_example?: string;
}

export type ReviewActionRequest = ReviewEventRequest;

export interface SessionTurnSnapshot {
  age_secs: number;
  risk_score: number;
  blocked: boolean;
  preview?: string;
  event_id?: string | null;
}

export interface SessionSnapshot {
  actor_key: string;
  last_seen_secs_ago: number;
  turn_count: number;
  probing_turns: number;
  blocked_turns: number;
  cumulative_risk: number;
  latest_risk: number;
  escalated: boolean;
  turns: SessionTurnSnapshot[];
}

export interface SessionsResponse {
  enabled: boolean;
  window_secs: number;
  sessions: SessionSnapshot[];
}
