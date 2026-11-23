import React, { useState, useEffect, useMemo } from 'react';
import { api } from '../api/client';
import { RuntimeSettingsPatch, RuntimeSettingsView, UpstreamProbeResult } from '../types';
import { ConfirmBar } from './ConfirmBar';
import { Check, Copy, PlugZap, RotateCcw, Save, ShieldAlert } from 'lucide-react';

interface SettingsFormState {
  inspect_timeout_ms: number;
  enable_session_tracking: boolean;
  session_window_secs: number;
  enable_classifier: boolean;
  classifier_threshold: number;
  classifier_uncertainty_min: number;
  upstream_llm_url: string;
  upstream_llm_api_key_input: string;
  clear_upstream_api_key: boolean;
  upstream_timeout_ms: number;
  topic_judge_url: string;
  topic_judge_api_key_input: string;
  clear_topic_judge_api_key: boolean;
  topic_judge_model: string;
  topic_judge_timeout_ms: number;
}

function toFormState(view: RuntimeSettingsView): SettingsFormState {
  return {
    inspect_timeout_ms: view.inspect_timeout_ms,
    enable_session_tracking: view.enable_session_tracking,
    session_window_secs: view.session_window_secs,
    enable_classifier: view.classifier_enabled,
    classifier_threshold: view.classifier_threshold,
    classifier_uncertainty_min: view.classifier_uncertainty_min,
    upstream_llm_url: view.upstream_llm_url ?? '',
    upstream_llm_api_key_input: '',
    clear_upstream_api_key: false,
    upstream_timeout_ms: view.upstream_timeout_ms,
    topic_judge_url: view.topic_judge_url ?? '',
    topic_judge_api_key_input: '',
    clear_topic_judge_api_key: false,
    topic_judge_model: view.topic_judge_model,
    topic_judge_timeout_ms: view.topic_judge_timeout_ms,
  };
}

export const SettingsPanel: React.FC = () => {
  const [serverView, setServerView] = useState<RuntimeSettingsView | null>(null);
  const [form, setForm] = useState<SettingsFormState | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [isTestingUpstream, setIsTestingUpstream] = useState<boolean>(false);
  const [isTestingJudge, setIsTestingJudge] = useState<boolean>(false);
  const [confirmingReset, setConfirmingReset] = useState<boolean>(false);
  const [probeResult, setProbeResult] = useState<UpstreamProbeResult | null>(null);
  const [judgeProbeResult, setJudgeProbeResult] = useState<UpstreamProbeResult | null>(null);
  const [copiedEndpoint, setCopiedEndpoint] = useState<boolean>(false);
  const [message, setMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadSettings = async () => {
    setIsLoading(true);
    try {
      const data = await api.getSettings();
      setServerView(data);
      setForm(toFormState(data));
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to load settings: ${String(err)}` });
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

  const isDirty = useMemo(() => {
    if (!serverView || !form) return false;
    const baseline = toFormState(serverView);
    return (
      form.inspect_timeout_ms !== baseline.inspect_timeout_ms ||
      form.enable_session_tracking !== baseline.enable_session_tracking ||
      form.session_window_secs !== baseline.session_window_secs ||
      form.enable_classifier !== baseline.enable_classifier ||
      Math.abs(form.classifier_threshold - baseline.classifier_threshold) > 0.0001 ||
      Math.abs(form.classifier_uncertainty_min - baseline.classifier_uncertainty_min) > 0.0001 ||
      form.upstream_llm_url.trim() !== baseline.upstream_llm_url.trim() ||
      form.upstream_llm_api_key_input.trim().length > 0 ||
      form.clear_upstream_api_key !== baseline.clear_upstream_api_key ||
      form.upstream_timeout_ms !== baseline.upstream_timeout_ms ||
      form.topic_judge_url.trim() !== baseline.topic_judge_url.trim() ||
      form.topic_judge_api_key_input.trim().length > 0 ||
      form.clear_topic_judge_api_key !== baseline.clear_topic_judge_api_key ||
      form.topic_judge_model.trim() !== baseline.topic_judge_model.trim() ||
      form.topic_judge_timeout_ms !== baseline.topic_judge_timeout_ms
    );
  }, [serverView, form]);

  const proxyEndpointUrl =
    typeof window !== 'undefined' ? `${window.location.origin}/v1/chat/completions` : '/v1/chat/completions';

  const handleCopyProxyUrl = async () => {
    try {
      await navigator.clipboard.writeText(proxyEndpointUrl);
      setCopiedEndpoint(true);
      window.setTimeout(() => setCopiedEndpoint(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleSave = async () => {
    if (!form) return;
    setIsSaving(true);
    setMessage(null);
    setProbeResult(null);
    try {
      const patch: RuntimeSettingsPatch = {
        inspect_timeout_ms: form.inspect_timeout_ms,
        enable_session_tracking: form.enable_session_tracking,
        session_window_secs: form.session_window_secs,
        enable_classifier: form.enable_classifier,
        classifier_threshold: form.classifier_threshold,
        classifier_uncertainty_min: form.classifier_uncertainty_min,
        upstream_llm_url: form.upstream_llm_url.trim(),
        upstream_timeout_ms: form.upstream_timeout_ms,
        topic_judge_url: form.topic_judge_url.trim(),
        topic_judge_model: form.topic_judge_model.trim(),
        topic_judge_timeout_ms: form.topic_judge_timeout_ms,
      };
      if (form.clear_upstream_api_key) {
        patch.clear_upstream_api_key = true;
      } else if (form.upstream_llm_api_key_input.trim()) {
        patch.upstream_llm_api_key = form.upstream_llm_api_key_input.trim();
      }
      if (form.clear_topic_judge_api_key) {
        patch.clear_topic_judge_api_key = true;
      } else if (form.topic_judge_api_key_input.trim()) {
        patch.topic_judge_api_key = form.topic_judge_api_key_input.trim();
      }

      setJudgeProbeResult(null);

      const updated = await api.updateSettings(patch);
      setServerView(updated);
      setForm(toFormState(updated));
      setMessage({
        type: 'success',
        text: 'Configuration saved to SQLite and applied immediately.',
      });
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to save settings: ${String(err)}` });
    } finally {
      setIsSaving(false);
    }
  };

  const handleResetToEnv = async () => {
    setConfirmingReset(false);
    setIsSaving(true);
    setMessage(null);
    setProbeResult(null);
    try {
      const updated = await api.resetSettings();
      setServerView(updated);
      setForm(toFormState(updated));
      setMessage({
        type: 'success',
        text: 'Cleared database overrides and restored boot environment defaults.',
      });
    } catch (err) {
      setMessage({ type: 'error', text: `Failed to reset settings: ${String(err)}` });
    } finally {
      setIsSaving(false);
    }
  };

  const handleDiscard = () => {
    if (!serverView) return;
    setForm(toFormState(serverView));
    setMessage(null);
    setConfirmingReset(false);
  };

  const handleTestUpstream = async () => {
    setIsTestingUpstream(true);
    setProbeResult(null);
    try {
      const res = await api.testUpstream();
      setProbeResult(res);
    } catch (err) {
      setProbeResult({ ok: false, message: `Probe request failed: ${String(err)}` });
    } finally {
      setIsTestingUpstream(false);
    }
  };

  const handleTestJudge = async () => {
    setIsTestingJudge(true);
    setJudgeProbeResult(null);
    try {
      const res = await api.testJudge();
      setJudgeProbeResult(res);
    } catch (err) {
      setJudgeProbeResult({ ok: false, message: `Judge probe failed: ${String(err)}` });
    } finally {
      setIsTestingJudge(false);
    }
  };

  if (isLoading || !form || !serverView) {
    return (
      <section className="surface surface-padded">
        <span className="panel-meta">Loading runtime firewall configuration...</span>
      </section>
    );
  }

  return (
    <div className="stack-lg">
      {/* Header Bar */}
      <section className="surface surface-padded">
        <div className="panel-header" style={{ marginBottom: 0 }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
              <h2 className="panel-title">Runtime Firewall Configuration</h2>
              <span className="tag tag-pass">Applies Live</span>
              {serverView.has_overrides ? (
                <span className="tag tag-warn">DB Overrides Active</span>
              ) : (
                <span className="tag tag-neutral">Env Defaults</span>
              )}
            </div>
            <p className="panel-meta" style={{ marginTop: '0.25rem' }}>
              Changes save persistently to SQLite and update the running inspection pipeline and reverse proxy immediately without container restarts.
            </p>
          </div>

          {serverView.has_overrides && !confirmingReset && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setConfirmingReset(true)}
              disabled={isSaving}
            >
              <RotateCcw size={13} aria-hidden="true" /> Reset to Env Defaults
            </button>
          )}
        </div>

        {confirmingReset && (
          <div style={{ marginTop: '0.85rem' }}>
            <ConfirmBar
              prompt="Clear all saved UI configuration overrides and revert to container environment variables?"
              confirmLabel="Revert to Env Defaults"
              confirmVariant="danger"
              onConfirm={handleResetToEnv}
              onCancel={() => setConfirmingReset(false)}
            />
          </div>
        )}
      </section>

      {message && (
        <div className={`alert-bar ${message.type}`} role="status">
          <span>{message.text}</span>
        </div>
      )}

      <div className="profile-editor-grid">
        {/* Column 1: OpenAI Reverse Proxy + Stage 3 Classifier */}
        <div className="stack-lg">
          <section className="surface surface-padded stack-md" aria-label="OpenAI reverse proxy settings">
            <div className="panel-header" style={{ marginBottom: 0 }}>
              <h3 className="panel-title">OpenAI Reverse Proxy</h3>
              <span className={`tag ${serverView.upstream_llm_url ? 'tag-pass' : 'tag-neutral'}`}>
                {serverView.upstream_llm_url ? 'Configured' : 'Disabled'}
              </span>
            </div>

            <div className="form-group">
              <span className="form-label">Drop-in Proxy Endpoint</span>
              <div style={{ display: 'flex', gap: '0.45rem', alignItems: 'center' }}>
                <input
                  type="text"
                  readOnly
                  className="input-control mono"
                  style={{ flex: 1, opacity: 0.9 }}
                  value={proxyEndpointUrl}
                  aria-label="Drop-in OpenAI proxy URL"
                />
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={handleCopyProxyUrl}
                >
                  {copiedEndpoint ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                  {copiedEndpoint ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="upstream-llm-url">
                <span>Upstream LLM Base URL</span>
                <span className="panel-meta">Leave blank to disable proxy (503)</span>
              </label>
              <input
                id="upstream-llm-url"
                type="url"
                placeholder="https://api.openai.com or http://host.docker.internal:11434"
                className="input-control mono"
                value={form.upstream_llm_url}
                onChange={(e) => setForm({ ...form, upstream_llm_url: e.target.value })}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="upstream-llm-key">
                <span>Upstream API Key Fallback</span>
                <span className="mono panel-meta">
                  {form.clear_upstream_api_key
                    ? 'Will be cleared on save'
                    : serverView.has_upstream_api_key
                    ? `Stored: ${serverView.upstream_llm_api_key_masked}`
                    : 'Not stored (uses client Authorization header)'}
                </span>
              </label>
              <div style={{ display: 'flex', gap: '0.45rem' }}>
                <input
                  id="upstream-llm-key"
                  type="password"
                  autoComplete="new-password"
                  placeholder={
                    serverView.has_upstream_api_key && !form.clear_upstream_api_key
                      ? 'Enter new key to replace stored credential...'
                      : 'sk-... (optional)'
                  }
                  className="input-control mono"
                  style={{ flex: 1 }}
                  value={form.upstream_llm_api_key_input}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      upstream_llm_api_key_input: e.target.value,
                      clear_upstream_api_key: false,
                    })
                  }
                />
                {(serverView.has_upstream_api_key || form.upstream_llm_api_key_input) && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() =>
                      setForm({
                        ...form,
                        upstream_llm_api_key_input: '',
                        clear_upstream_api_key: serverView.has_upstream_api_key
                          ? !form.clear_upstream_api_key
                          : false,
                      })
                    }
                  >
                    {form.clear_upstream_api_key ? 'Undo Clear' : 'Clear Key'}
                  </button>
                )}
              </div>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="upstream-timeout">
                <span>Upstream Request Timeout (ms)</span>
                <span className="panel-meta">500 – 300,000 ms</span>
              </label>
              <input
                id="upstream-timeout"
                type="number"
                min={500}
                max={300000}
                step={500}
                className="input-control mono tabular"
                value={form.upstream_timeout_ms}
                onChange={(e) =>
                  setForm({
                    ...form,
                    upstream_timeout_ms: Math.max(500, parseInt(e.target.value, 10) || 500),
                  })
                }
              />
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleTestUpstream}
                disabled={isTestingUpstream || isDirty || !serverView.upstream_llm_url}
                title={isDirty ? 'Save changes first to probe updated URL' : 'Probe /v1/models on configured upstream'}
              >
                <PlugZap size={13} aria-hidden="true" />
                {isTestingUpstream ? 'Probing...' : 'Test Saved Upstream'}
              </button>
              {isDirty && serverView.upstream_llm_url && (
                <span className="panel-meta">Save changes before probing.</span>
              )}
            </div>

            {probeResult && (
              <div className={`alert-bar ${probeResult.ok ? 'success' : 'error'}`} role="status">
                <span>
                  {probeResult.message}
                  {probeResult.latency_ms !== undefined ? ` (${probeResult.latency_ms.toFixed(0)} ms)` : ''}
                </span>
              </div>
            )}
          </section>

          <section className="surface surface-padded stack-md" aria-label="Stage 3 sequence classifier settings">
            <div className="panel-header" style={{ marginBottom: 0 }}>
              <h3 className="panel-title">Stage 3 Sequence Classifier</h3>
              <span className={`tag ${serverView.classifier_enabled ? 'tag-pass' : 'tag-neutral'}`}>
                {serverView.classifier_enabled
                  ? serverView.classifier_warmed
                    ? 'Warmed'
                    : 'Loading'
                  : 'Disabled'}
              </span>
            </div>

            <div className="form-group">
              <span className="form-label">Sequence Classifier Cascade</span>
              <div className="segmented">
                <button
                  type="button"
                  className={`seg-btn ${form.enable_classifier ? 'active' : ''}`}
                  aria-pressed={form.enable_classifier}
                  onClick={() => setForm({ ...form, enable_classifier: true })}
                >
                  Enabled
                </button>
                <button
                  type="button"
                  className={`seg-btn ${!form.enable_classifier ? 'active' : ''}`}
                  aria-pressed={!form.enable_classifier}
                  onClick={() => setForm({ ...form, enable_classifier: false })}
                >
                  Disabled
                </button>
              </div>
              <span className="panel-meta">
                Runs DeBERTa ONNX classification on gray-zone prompts and persists across restarts.
              </span>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="clf-threshold">
                <span>Classifier Block Threshold</span>
                <span className="mono tabular">{form.classifier_threshold.toFixed(2)}</span>
              </label>
              <input
                id="clf-threshold"
                type="range"
                min="0.10"
                max="0.99"
                step="0.01"
                className="form-range"
                value={form.classifier_threshold}
                onChange={(e) => setForm({ ...form, classifier_threshold: parseFloat(e.target.value) })}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="clf-uncertainty-min">
                <span>Gray-Zone Gate Lower Bound</span>
                <span className="mono tabular">{form.classifier_uncertainty_min.toFixed(2)}</span>
              </label>
              <input
                id="clf-uncertainty-min"
                type="range"
                min="0.05"
                max="0.90"
                step="0.05"
                className="form-range"
                value={form.classifier_uncertainty_min}
                onChange={(e) =>
                  setForm({ ...form, classifier_uncertainty_min: parseFloat(e.target.value) })
                }
              />
            </div>
          </section>
        </div>

        {/* Column 2: Inspection SLA, Session Tracking, Read-only Environment Info */}
        <div className="stack-lg">
          <section className="surface surface-padded stack-md" aria-label="Pipeline SLA and session tracking">
            <h3 className="panel-title">Pipeline SLA &amp; Multi-Turn Tracking</h3>

            <div className="form-group">
              <label className="form-label" htmlFor="inspect-timeout-ms">
                <span>Inspection SLA Fail-Closed Timeout (ms)</span>
                <span className="panel-meta">10 – 60,000 ms</span>
              </label>
              <input
                id="inspect-timeout-ms"
                type="number"
                min={10}
                max={60000}
                step={50}
                className="input-control mono tabular"
                value={form.inspect_timeout_ms}
                onChange={(e) =>
                  setForm({
                    ...form,
                    inspect_timeout_ms: Math.max(10, parseInt(e.target.value, 10) || 10),
                  })
                }
              />
            </div>

            <div className="form-grid-2">
              <div className="form-group">
                <span className="form-label">Session Escalation Tracker</span>
                <div className="segmented">
                  <button
                    type="button"
                    className={`seg-btn ${form.enable_session_tracking ? 'active' : ''}`}
                    aria-pressed={form.enable_session_tracking}
                    onClick={() => setForm({ ...form, enable_session_tracking: true })}
                  >
                    Enabled
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${!form.enable_session_tracking ? 'active' : ''}`}
                    aria-pressed={!form.enable_session_tracking}
                    onClick={() => setForm({ ...form, enable_session_tracking: false })}
                  >
                    Disabled
                  </button>
                </div>
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="session-window-secs">
                  Sliding Window (secs)
                </label>
                <input
                  id="session-window-secs"
                  type="number"
                  min={5}
                  max={86400}
                  disabled={!form.enable_session_tracking}
                  className="input-control mono tabular"
                  value={form.session_window_secs}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      session_window_secs: Math.max(5, parseInt(e.target.value, 10) || 5),
                    })
                  }
                />
              </div>
            </div>
          </section>

          <section className="surface surface-padded stack-md" aria-label="Topic Judge LLM configuration">
            <div className="panel-header" style={{ marginBottom: 0 }}>
              <h3 className="panel-title">Topic Judge LLM (Borderline Tie-Breaker)</h3>
              <span className="tag tag-neutral">Optional</span>
            </div>
            <p className="panel-meta">
              Used asynchronously outside the 500ms core SLA only when a topic score lands in the borderline zone. Defaults to Upstream LLM endpoint &amp; key if left blank.
            </p>

            <div className="form-group">
              <label className="form-label" htmlFor="topic-judge-url">
                Judge Chat Completions Base URL
              </label>
              <input
                id="topic-judge-url"
                type="url"
                placeholder={serverView.upstream_llm_url || 'https://api.openai.com/v1'}
                className="input-control mono"
                value={form.topic_judge_url}
                onChange={(e) => setForm({ ...form, topic_judge_url: e.target.value })}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="topic-judge-key">
                <span>Topic Judge API Key</span>
                <span className="panel-meta">
                  {form.clear_topic_judge_api_key
                    ? 'Will be cleared on save'
                    : serverView.has_topic_judge_api_key
                    ? `Stored: ${serverView.topic_judge_api_key_masked}`
                    : 'Not stored (falls back to Upstream key)'}
                </span>
              </label>
              <div style={{ display: 'flex', gap: '0.45rem' }}>
                <input
                  id="topic-judge-key"
                  type="password"
                  autoComplete="new-password"
                  placeholder={
                    serverView.has_topic_judge_api_key && !form.clear_topic_judge_api_key
                      ? 'Enter new key to replace stored credential...'
                      : 'sk-... (optional)'
                  }
                  className="input-control mono"
                  style={{ flex: 1 }}
                  value={form.topic_judge_api_key_input}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      topic_judge_api_key_input: e.target.value,
                      clear_topic_judge_api_key: false,
                    })
                  }
                />
                {(serverView.has_topic_judge_api_key || form.topic_judge_api_key_input) && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() =>
                      setForm({
                        ...form,
                        topic_judge_api_key_input: '',
                        clear_topic_judge_api_key: serverView.has_topic_judge_api_key
                          ? !form.clear_topic_judge_api_key
                          : false,
                      })
                    }
                  >
                    {form.clear_topic_judge_api_key ? 'Undo Clear' : 'Clear Key'}
                  </button>
                )}
              </div>
            </div>

            <div className="form-grid-2">
              <div className="form-group">
                <label className="form-label" htmlFor="topic-judge-model">
                  Judge Model
                </label>
                <input
                  id="topic-judge-model"
                  type="text"
                  className="input-control mono"
                  placeholder="gpt-4o-mini"
                  value={form.topic_judge_model}
                  onChange={(e) => setForm({ ...form, topic_judge_model: e.target.value })}
                />
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="topic-judge-timeout">
                  <span>Judge Timeout (ms)</span>
                  <span className="panel-meta">100 – 30,000 ms</span>
                </label>
                <input
                  id="topic-judge-timeout"
                  type="number"
                  min={100}
                  max={30000}
                  step={100}
                  className="input-control mono tabular"
                  value={form.topic_judge_timeout_ms}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      topic_judge_timeout_ms: Math.max(
                        100,
                        parseInt(e.target.value, 10) || 100
                      ),
                    })
                  }
                />
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleTestJudge}
                disabled={
                  isTestingJudge ||
                  isDirty ||
                  (!serverView.topic_judge_url && !serverView.upstream_llm_url)
                }
                title={
                  isDirty
                    ? 'Save changes first to probe updated Judge settings'
                    : 'Send minimal classification ping to configured Judge LLM'
                }
              >
                <PlugZap size={13} aria-hidden="true" />
                {isTestingJudge ? 'Probing...' : 'Test Saved Judge'}
              </button>
              {isDirty && (serverView.topic_judge_url || serverView.upstream_llm_url) && (
                <span className="panel-meta">Save changes before probing.</span>
              )}
            </div>

            {judgeProbeResult && (
              <div
                className={`alert-bar ${judgeProbeResult.ok ? 'success' : 'error'}`}
                role="status"
              >
                <span>
                  {judgeProbeResult.message}
                  {judgeProbeResult.latency_ms !== undefined &&
                    ` (${judgeProbeResult.latency_ms.toFixed(0)} ms)`}
                </span>
              </div>
            )}
          </section>

          <section className="surface surface-padded stack-md" aria-label="Read-only boot environment">
            <div className="panel-header" style={{ marginBottom: 0 }}>
              <h3 className="panel-title">Boot Environment &amp; Infrastructure</h3>
              <span className="tag tag-neutral">Restart Only</span>
            </div>

            <div className="stack-md" style={{ gap: '0.6rem', fontSize: '0.82rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Listen Address</span>
                <span className="mono">{serverView.read_only.host}:{serverView.read_only.port}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
                <span style={{ color: 'var(--text-secondary)' }}>SQLite Database</span>
                <span className="mono">{serverView.read_only.database_path}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Attack Seed Corpus</span>
                <span className="mono">{serverView.read_only.corpus_path}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
                <span style={{ color: 'var(--text-secondary)' }}>ONNX Embedding Pool</span>
                <span className="mono tabular">{serverView.read_only.embedding_pool_size} workers</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Classifier Model ID</span>
                <span className="mono" style={{ textAlign: 'right' }}>{serverView.read_only.classifier_model_id}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem', alignItems: 'center' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Data-Plane Auth (`FIREWALL_API_KEY`)</span>
                <span className={`tag ${serverView.read_only.firewall_auth_configured ? 'tag-pass' : 'tag-warn'}`}>
                  {serverView.read_only.firewall_auth_configured ? 'Bearer Protected' : 'Open (No Key)'}
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem', alignItems: 'center' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Admin Console Auth (`FIREWALL_ADMIN_KEY`)</span>
                <span className={`tag ${serverView.read_only.admin_auth_configured ? 'tag-pass' : 'tag-warn'}`}>
                  {serverView.read_only.admin_auth_configured ? 'Cookie + Bearer Protected' : 'Open / Disabled'}
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem', alignItems: 'center' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Secret Encryption (`SETTINGS_ENCRYPTION_KEY`)</span>
                <span className={`tag ${serverView.read_only.secret_encryption_configured ? 'tag-pass' : 'tag-neutral'}`}>
                  {serverView.read_only.secret_encryption_configured ? 'AES-256-GCM Active' : 'Unset'}
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '1rem' }}>
                <span style={{ color: 'var(--text-secondary)' }}>Event Retention / Prompt Storage</span>
                <span className="mono">
                  {serverView.read_only.event_retention_days > 0 ? `${serverView.read_only.event_retention_days}d` : '∞'} / {serverView.read_only.prompt_storage_mode}
                </span>
              </div>
            </div>

            {(!serverView.read_only.firewall_auth_configured || !serverView.read_only.admin_auth_configured) && (
              <div className="panel-meta" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <ShieldAlert size={13} aria-hidden="true" />
                Set both <code className="mono">FIREWALL_API_KEY</code> and <code className="mono">FIREWALL_ADMIN_KEY</code> to isolate inference callers from admin routes.
              </div>
            )}
          </section>

          {/* Sticky Save / Discard Bar */}
          <div className="surface surface-padded" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              {isDirty ? (
                <span className="tag tag-warn">Unsaved changes</span>
              ) : (
                <span className="panel-meta">All settings synced with server.</span>
              )}
            </div>

            <div className="toolbar-group">
              {isDirty && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={handleDiscard}
                  disabled={isSaving}
                >
                  Discard
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={handleSave}
                disabled={isSaving || !isDirty}
              >
                <Save size={13} aria-hidden="true" />
                {isSaving ? 'Saving...' : 'Save Configuration'}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
