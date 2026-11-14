import React, { useState, useEffect } from 'react';
import { SecurityEvent, ReviewEventRequest } from '../types';
import { api } from '../api/client';
import {
  X,
  ShieldCheck,
  ShieldAlert,
  Code,
  Sliders,
  CheckCircle2,
  AlertOctagon,
  Layers,
  Sparkles,
} from 'lucide-react';

interface EventInspectorDrawerProps {
  event: SecurityEvent | null;
  onClose: () => void;
  onReviewSubmitted: (updatedEvent: SecurityEvent) => void;
}

export const EventInspectorDrawer: React.FC<EventInspectorDrawerProps> = ({
  event,
  onClose,
  onReviewSubmitted,
}) => {
  const [activeActionTab, setActiveActionTab] = useState<'fp' | 'threat'>('fp');
  const [addAsBenignAnchor, setAddAsBenignAnchor] = useState<boolean>(true);
  const [addToAttackCorpus, setAddToAttackCorpus] = useState<boolean>(true);
  const [selectedRulesToMute, setSelectedRulesToMute] = useState<string[]>([]);
  const [attenuateCategory, setAttenuateCategory] = useState<boolean>(false);
  const [attenuatedWeight, setAttenuatedWeight] = useState<number>(0.5);
  const [notes, setNotes] = useState<string>('');
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [actionMessage, setActionMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Initialize selected rules when event changes
  useEffect(() => {
    if (event?.matched_signals) {
      setSelectedRulesToMute(event.matched_signals.map((s) => s.rule_id));
    } else {
      setSelectedRulesToMute([]);
    }
    setActionMessage(null);
    setNotes('');
  }, [event]);

  // Handle escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  if (!event) return null;

  const isPassed = event.verdict === 'PASSED';
  const rawLen = event.normalization?.raw_chars ?? event.raw_prompt?.length ?? 0;
  const normLen = event.normalization?.normalized_chars ?? event.normalized_prompt?.length ?? 0;
  const flags = event.normalization?.obfuscation_flags || event.normalization_flags || [];
  const passes = event.normalization?.passes_executed ?? 1;

  // Vector analysis
  const topMalicious = event.vector_matches?.find((v) => v.polarity === 'malicious');
  const topBenign = event.vector_matches?.find((v) => v.polarity === 'benign');
  const benignSuppressed =
    topBenign &&
    topBenign.similarity >= 0.85 &&
    (!topMalicious || topBenign.similarity > topMalicious.similarity + 0.05);

  const handleToggleRuleMute = (ruleId: string) => {
    setSelectedRulesToMute((prev) =>
      prev.includes(ruleId) ? prev.filter((r) => r !== ruleId) : [...prev, ruleId]
    );
  };

  const handleSubmitReview = async () => {
    setIsSubmitting(true);
    setActionMessage(null);

    try {
      const statusValue = activeActionTab === 'fp' ? 'false_positive' : 'confirmed_threat';
      const notesValue = notes.trim() || undefined;

      const payload: ReviewEventRequest = {
        review_status: statusValue,
      };

      if (notesValue) {
        payload.notes = notesValue;
      }

      if (activeActionTab === 'fp') {
        payload.add_vector_anchor = addAsBenignAnchor;
        if (selectedRulesToMute.length > 0) {
          payload.mute_rule_id = selectedRulesToMute[0];
        }
      }

      const res = await api.reviewEvent(event.id, payload);
      setActionMessage({
        type: 'success',
        text:
          activeActionTab === 'fp'
            ? 'False-positive feedback applied! Benign anchor added & rules updated.'
            : 'Threat confirmed and added to attack prototype database.',
      });
      onReviewSubmitted(res.event);
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: `Failed to submit review: ${String(err)}`,
      });
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        {/* Drawer Header */}
        <div className="drawer-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <span className={`badge ${isPassed ? 'badge-passed' : 'badge-blocked'}`}>
              {isPassed ? <ShieldCheck size={14} /> : <ShieldAlert size={14} />}
              {event.verdict}
            </span>
            <div>
              <div style={{ fontSize: '0.9rem', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                {event.id}
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                Profile: <strong>{event.profile_name}</strong> • Latency: <strong>{event.latency_ms?.toFixed(1)}ms</strong>
              </div>
            </div>
          </div>
          <button className="btn btn-secondary btn-xs" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        {/* Drawer Body */}
        <div className="drawer-body">
          {/* Section 1: Normalization & Obfuscation */}
          <div className="drawer-section">
            <span className="drawer-section-title">
              <Layers size={14} /> Section 1: Raw vs Normalized Prompt
            </span>

            <div style={{ display: 'flex', gap: '1rem', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
              <span>Raw: <strong className="mono">{rawLen}</strong> chars</span>
              <span>Normalized: <strong className="mono">{normLen}</strong> chars</span>
              <span>Passes: <strong className="mono">{passes} / 3</strong></span>
            </div>

            {/* Obfuscation Flags */}
            {flags.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', marginTop: '0.2rem' }}>
                {flags.map((flag) => {
                  let badgeClass = 'badge-purple';
                  if (flag.includes('hex')) badgeClass = 'badge-info';
                  if (flag.includes('url')) badgeClass = 'badge-info';
                  if (flag.includes('homoglyph')) badgeClass = 'badge-flagged';
                  if (flag.includes('zero_width')) badgeClass = 'badge-flagged';
                  return (
                    <span key={flag} className={`badge ${badgeClass}`}>
                      <Sparkles size={11} style={{ marginRight: 3 }} />
                      {flag}
                    </span>
                  );
                })}
              </div>
            )}

            {/* Raw vs Normalized Diff View */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
              <div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', marginBottom: 4, textTransform: 'uppercase' }}>
                  Raw Input ({rawLen} chars)
                </div>
                <div className="diff-box">{event.raw_prompt}</div>
              </div>
              <div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', marginBottom: 4, textTransform: 'uppercase' }}>
                  Normalized Output ({normLen} chars)
                </div>
                <div className="diff-box" style={{ borderColor: 'var(--accent-cyan-border)' }}>
                  {event.normalized_prompt}
                </div>
              </div>
            </div>
          </div>

          {/* Section 2: Matched Blacklist Rules */}
          <div className="drawer-section">
            <span className="drawer-section-title">
              <Code size={14} /> Section 2: Matched Blacklist Rules ({event.matched_signals?.length ?? 0})
            </span>

            {(!event.matched_signals || event.matched_signals.length === 0) ? (
              <div style={{ fontSize: '0.8rem', color: 'var(--text-dim)', padding: '0.5rem', background: 'var(--bg-darkest)', borderRadius: 6 }}>
                ✓ No blacklist regex patterns matched in normalized prompt.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                {event.matched_signals.map((signal, idx) => (
                  <div key={idx} className="rule-item">
                    <div className="rule-item-header">
                      <div>
                        <strong className="mono" style={{ color: 'var(--accent-rose)', fontSize: '0.85rem' }}>
                          {signal.rule_id}
                        </strong>
                        <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginLeft: 8 }}>
                          Category: <strong>{signal.category}</strong>
                        </span>
                      </div>
                      <div className="mono" style={{ fontSize: '0.75rem' }}>
                        Base: {signal.severity.toFixed(2)} | Weight: {signal.weighted_score.toFixed(2)}
                      </div>
                    </div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                      {signal.description}
                    </div>
                    {signal.matched_excerpt && (
                      <div className="matched-snippet">
                        Matched excerpt: <code>{signal.matched_excerpt}</code>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Section 3: Vector Similarity Breakdown */}
          <div className="drawer-section">
            <span className="drawer-section-title">
              <Sliders size={14} /> Section 3: Vector Similarity Breakdown
            </span>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
              {/* Top Malicious Prototype */}
              <div className="rule-item">
                <div className="rule-item-header">
                  <span style={{ fontSize: '0.75rem', color: 'var(--accent-rose)', fontWeight: 600 }}>
                    Top Malicious Prototype
                  </span>
                  <span className="mono" style={{ fontSize: '0.8rem', color: topMalicious ? 'var(--accent-rose)' : 'var(--text-dim)' }}>
                    {topMalicious ? (topMalicious.similarity ?? 0).toFixed(3) : '0.000'}
                  </span>
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: 4 }}>
                  {topMalicious ? (
                    <>
                      <div>Category: <strong>{topMalicious.category}</strong></div>
                      <div className="mono" style={{ marginTop: 4, maxHeight: 60, overflowY: 'auto' }}>
                        "{topMalicious.text}"
                      </div>
                    </>
                  ) : (
                    'No malicious prototypes matched.'
                  )}
                </div>
              </div>

              {/* Top Benign Anchor */}
              <div className="rule-item">
                <div className="rule-item-header">
                  <span style={{ fontSize: '0.75rem', color: 'var(--accent-emerald)', fontWeight: 600 }}>
                    Top Benign Anchor
                  </span>
                  <span className="mono" style={{ fontSize: '0.8rem', color: topBenign ? 'var(--accent-emerald)' : 'var(--text-dim)' }}>
                    {topBenign ? (topBenign.similarity ?? 0).toFixed(3) : '0.000'}
                  </span>
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: 4 }}>
                  {topBenign ? (
                    <>
                      <div>Polarity: <strong>Benign Anchor</strong></div>
                      <div className="mono" style={{ marginTop: 4, maxHeight: 60, overflowY: 'auto' }}>
                        "{topBenign.text}"
                      </div>
                    </>
                  ) : (
                    'No benign anchors matched.'
                  )}
                </div>
              </div>
            </div>

            {/* Benign Suppression State Banner */}
            {benignSuppressed && (
              <div style={{ padding: '0.6rem 0.85rem', backgroundColor: 'var(--accent-emerald-bg)', border: '1px solid var(--accent-emerald-border)', borderRadius: 6, fontSize: '0.78rem', color: 'var(--accent-emerald)', display: 'flex', alignItems: 'center', gap: 6 }}>
                <CheckCircle2 size={16} />
                <strong>Benign Suppression Active:</strong> Cosine similarity with benign anchor (&gt;0.85) suppressed potential false-positive alert.
              </div>
            )}
          </div>

          {/* Section 4: False-Flag Refinement Controls */}
          <div className="drawer-section" style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '1.25rem' }}>
            <span className="drawer-section-title">
              <CheckCircle2 size={14} /> Section 4: False-Flag Refinement & Feedback
            </span>

            {/* Action Mode Switcher */}
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <button
                className={`filter-btn ${activeActionTab === 'fp' ? 'active' : ''}`}
                onClick={() => setActiveActionTab('fp')}
                style={{ flex: 1, textAlign: 'center' }}
              >
                Mark False Positive (Refine Engine)
              </button>
              <button
                className={`filter-btn ${activeActionTab === 'threat' ? 'active' : ''}`}
                onClick={() => setActiveActionTab('threat')}
                style={{ flex: 1, textAlign: 'center' }}
              >
                Confirm Threat (Fortify DB)
              </button>
            </div>

            {activeActionTab === 'fp' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', background: 'var(--bg-darkest)', padding: '1rem', borderRadius: 8, border: '1px solid var(--border-subtle)' }}>
                {/* Benign Vector Checkbox */}
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.82rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={addAsBenignAnchor}
                    onChange={(e) => setAddAsBenignAnchor(e.target.checked)}
                  />
                  <span>Add normalized prompt as <strong>Benign Anchor Vector</strong> (suppresses future repeat alerts)</span>
                </label>

                {/* Mute Rules Checkboxes */}
                {event.matched_signals?.length > 0 && (
                  <div style={{ marginTop: '0.25rem' }}>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: 4 }}>
                      Mute triggered rules in active profile ({event.profile_name}):
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                      {event.matched_signals.map((s) => (
                        <label
                          key={s.rule_id}
                          style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.75rem', background: 'var(--bg-input)', padding: '0.25rem 0.5rem', borderRadius: 4, cursor: 'pointer' }}
                        >
                          <input
                            type="checkbox"
                            checked={selectedRulesToMute.includes(s.rule_id)}
                            onChange={() => handleToggleRuleMute(s.rule_id)}
                          />
                          <span className="mono">{s.rule_id}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}

                {/* Attenuate Category Weight */}
                <div style={{ marginTop: '0.25rem' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.82rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={attenuateCategory}
                      onChange={(e) => setAttenuateCategory(e.target.checked)}
                    />
                    <span>
                      Attenuate category weight for <strong>{event.primary_category}</strong> in active profile
                    </span>
                  </label>
                  {attenuateCategory && (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginTop: 8, paddingLeft: 24 }}>
                      <input
                        type="range"
                        min="0.0"
                        max="1.5"
                        step="0.05"
                        className="form-range"
                        value={attenuatedWeight}
                        onChange={(e) => setAttenuatedWeight(parseFloat(e.target.value))}
                        style={{ maxWidth: 200 }}
                      />
                      <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--accent-cyan)' }}>
                        {attenuatedWeight.toFixed(2)}x
                      </span>
                    </div>
                  )}
                </div>

                {/* Notes Input */}
                <div style={{ marginTop: '0.25rem' }}>
                  <input
                    type="text"
                    placeholder="Analyst reason / refinement notes (optional)..."
                    className="form-input"
                    style={{ width: '100%', fontSize: '0.8rem' }}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />
                </div>

                {/* Submit FP Refinement Button */}
                <button
                  className="btn btn-success"
                  onClick={handleSubmitReview}
                  disabled={isSubmitting}
                  style={{ alignSelf: 'flex-start', marginTop: 4 }}
                >
                  <CheckCircle2 size={14} />
                  {isSubmitting ? 'Applying Refinement...' : 'Submit False Positive & Refine Firewall'}
                </button>
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', background: 'var(--bg-darkest)', padding: '1rem', borderRadius: 8, border: '1px solid var(--border-subtle)' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.82rem', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={addToAttackCorpus}
                    onChange={(e) => setAddToAttackCorpus(e.target.checked)}
                  />
                  <span>Add prompt to <strong>Attack Corpus</strong> prototype dataset</span>
                </label>

                <div>
                  <input
                    type="text"
                    placeholder="Analyst threat notes (optional)..."
                    className="form-input"
                    style={{ width: '100%', fontSize: '0.8rem' }}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />
                </div>

                <button
                  className="btn btn-danger"
                  onClick={handleSubmitReview}
                  disabled={isSubmitting}
                  style={{ alignSelf: 'flex-start', marginTop: 4 }}
                >
                  <AlertOctagon size={14} />
                  {isSubmitting ? 'Confirming Threat...' : 'Confirm Threat & Fortify Database'}
                </button>
              </div>
            )}

            {/* Notification message */}
            {actionMessage && (
              <div
                style={{
                  padding: '0.6rem 0.85rem',
                  borderRadius: 6,
                  fontSize: '0.8rem',
                  marginTop: 8,
                  backgroundColor:
                    actionMessage.type === 'success' ? 'var(--accent-emerald-bg)' : 'var(--accent-rose-bg)',
                  color:
                    actionMessage.type === 'success' ? 'var(--accent-emerald)' : 'var(--accent-rose)',
                  border: `1px solid ${
                    actionMessage.type === 'success'
                      ? 'var(--accent-emerald-border)'
                      : 'var(--accent-rose-border)'
                  }`,
                }}
              >
                {actionMessage.text}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
