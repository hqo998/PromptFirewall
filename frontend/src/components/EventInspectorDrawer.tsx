import React, { useState, useEffect, useRef } from 'react';
import { SecurityEvent, ReviewEventRequest, RiskProfile } from '../types';
import { api } from '../api/client';
import { formatCategory, formatPromptCategory, formatTime, verdictTagClass } from '../utils/format';
import { ConfirmBar } from './ConfirmBar';
import { X } from 'lucide-react';

interface EventInspectorDrawerProps {
  event: SecurityEvent | null;
  profiles?: RiskProfile[];
  onClose: () => void;
  onReviewSubmitted: (updatedEvent: SecurityEvent) => void;
  onProfileUpdated?: () => void;
}

export const EventInspectorDrawer: React.FC<EventInspectorDrawerProps> = ({
  event,
  profiles = [],
  onClose,
  onReviewSubmitted,
  onProfileUpdated,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const closeTimerRef = useRef<number | null>(null);

  const [activeActionTab, setActiveActionTab] = useState<'fp' | 'threat'>('fp');
  const [addAsBenignAnchor, setAddAsBenignAnchor] = useState<boolean>(true);
  const [addToAttackCorpus, setAddToAttackCorpus] = useState<boolean>(true);
  const [selectedRulesToMute, setSelectedRulesToMute] = useState<string[]>([]);
  const [attenuateCategory, setAttenuateCategory] = useState<boolean>(false);
  const [attenuatedWeight, setAttenuatedWeight] = useState<number>(0.5);
  const [refineTopicSample, setRefineTopicSample] = useState<boolean>(false);
  const [topicRefineTarget, setTopicRefineTarget] = useState<string>('');
  const [notes, setNotes] = useState<string>('');
  const [confirmingSubmit, setConfirmingSubmit] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [actionMessage, setActionMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const rawPrompt = event?.raw_prompt ?? '';
  const isHashOnlyPrompt = rawPrompt.startsWith('sha256:');
  const targetProfile = event
    ? profiles.find((p) => p.name === event.profile_name) || profiles.find((p) => p.is_active)
    : undefined;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (event) {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [event]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleClose = () => {
      onClose();
    };
    dialog.addEventListener('close', handleClose);

    // Fallback for browsers without <dialog closedby="any">
    let cleanupOutside: (() => void) | undefined;
    if (!('closedBy' in HTMLDialogElement.prototype)) {
      let pressedOutside = false;
      const isOutside = (e: PointerEvent) => {
        const r = dialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      const onDown = (e: PointerEvent) => {
        pressedOutside = isOutside(e);
      };
      const onUp = (e: PointerEvent) => {
        if (pressedOutside && isOutside(e)) dialog.close();
      };
      dialog.addEventListener('pointerdown', onDown);
      dialog.addEventListener('pointerup', onUp);
      cleanupOutside = () => {
        dialog.removeEventListener('pointerdown', onDown);
        dialog.removeEventListener('pointerup', onUp);
      };
    }

    // Trap Tab / Shift+Tab focus inside the modal drawer while open
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Tab') return;
      const focusable = Array.from(
        dialog.querySelectorAll<HTMLElement>(
          'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'
        )
      ).filter((el) => el.offsetParent !== null);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey) {
        if (document.activeElement === first || !dialog.contains(document.activeElement)) {
          e.preventDefault();
          last.focus();
        }
      } else if (document.activeElement === last || !dialog.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      }
    };
    dialog.addEventListener('keydown', handleKeyDown);

    return () => {
      dialog.removeEventListener('close', handleClose);
      dialog.removeEventListener('keydown', handleKeyDown);
      cleanupOutside?.();
    };
  }, [onClose]);

  useEffect(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    if (event?.matched_signals) {
      setSelectedRulesToMute(event.matched_signals.map((s) => s.rule_id));
    } else {
      setSelectedRulesToMute([]);
    }
    setAttenuateCategory(false);
    const hashOnly = Boolean(event?.raw_prompt?.startsWith('sha256:'));
    setAddAsBenignAnchor(!hashOnly);
    setAddToAttackCorpus(!hashOnly);
    setRefineTopicSample(false);
    setTopicRefineTarget(event?.topic_matches?.[0]?.topic_id ?? '');
    const currentWeight = event ? targetProfile?.category_weights?.[event.primary_category] : undefined;
    setAttenuatedWeight(currentWeight !== undefined ? Math.max(0, Number((currentWeight * 0.5).toFixed(2))) : 0.5);
    setActionMessage(null);
    setConfirmingSubmit(false);
    setNotes(event?.review_notes ?? '');
    return () => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
        closeTimerRef.current = null;
      }
    };
  }, [event?.id]);

  useEffect(() => {
    if (!event) return;
    const currentWeight = targetProfile?.category_weights?.[event.primary_category];
    setAttenuatedWeight(currentWeight !== undefined ? Math.max(0, Number((currentWeight * 0.5).toFixed(2))) : 0.5);
  }, [event?.id, targetProfile?.id]);

  const handleToggleRuleMute = (ruleId: string) => {
    setSelectedRulesToMute((prev) =>
      prev.includes(ruleId) ? prev.filter((r) => r !== ruleId) : [...prev, ruleId]
    );
  };

  const pendingDbChanges: string[] = [];
  if (event) {
    if (activeActionTab === 'fp') {
      if (addAsBenignAnchor && !isHashOnlyPrompt) pendingDbChanges.push('add benign anchor to corpus');
      if (selectedRulesToMute.length > 0) {
        pendingDbChanges.push(
          `mute ${selectedRulesToMute.join(', ')} in ${targetProfile?.name ?? event.profile_name}`
        );
      }
      if (attenuateCategory && targetProfile && event.primary_category !== 'benign') {
        pendingDbChanges.push(
          `set ${formatCategory(event.primary_category)} weight to ${attenuatedWeight.toFixed(2)}× in ${targetProfile.name}`
        );
      }
      if (refineTopicSample && topicRefineTarget && !isHashOnlyPrompt) {
        const topicName =
          event.topic_matches?.find((t) => t.topic_id === topicRefineTarget)?.name ??
          topicRefineTarget;
        pendingDbChanges.push(`add prompt as counter-example to "${topicName}"`);
      }
    } else {
      if (addToAttackCorpus && !isHashOnlyPrompt) {
        pendingDbChanges.push('add prompt to attack corpus');
      }
      if (refineTopicSample && topicRefineTarget && !isHashOnlyPrompt) {
        const topicName =
          event.topic_matches?.find((t) => t.topic_id === topicRefineTarget)?.name ??
          topicRefineTarget;
        pendingDbChanges.push(`add prompt as positive example to "${topicName}"`);
      }
    }
  }

  const handleReviewTrigger = () => {
    if (pendingDbChanges.length > 0) {
      setConfirmingSubmit(true);
      return;
    }
    handleSubmitReview();
  };

  const handleSubmitReview = async () => {
    if (!event) return;
    setConfirmingSubmit(false);
    setIsSubmitting(true);
    setActionMessage(null);

    try {
      const statusValue = activeActionTab === 'fp' ? 'false_positive' : 'confirmed_threat';
      const notesValue = notes.trim() || undefined;
      const needsWeightUpdate =
        activeActionTab === 'fp' && attenuateCategory && Boolean(targetProfile) && event.primary_category !== 'benign';

      const payload: ReviewEventRequest = {
        review_status: statusValue,
        ...(notesValue && { notes: notesValue }),
      };

      if (activeActionTab === 'fp') {
        payload.add_vector_anchor = !isHashOnlyPrompt && addAsBenignAnchor;
        if (selectedRulesToMute.length > 0) {
          payload.mute_rule_id = selectedRulesToMute[0];
        }
        if (needsWeightUpdate) {
          payload.adjust_category_weight = {
            category: event.primary_category,
            new_weight: attenuatedWeight,
          };
        }
        if (refineTopicSample && topicRefineTarget && !isHashOnlyPrompt) {
          payload.add_topic_counter_example = topicRefineTarget;
        }
      } else {
        payload.add_vector_anchor = !isHashOnlyPrompt && addToAttackCorpus;
        if (refineTopicSample && topicRefineTarget && !isHashOnlyPrompt) {
          payload.add_topic_example = topicRefineTarget;
        }
      }

      const res = await api.reviewEvent(event.id, payload);

      // Apply remaining rule mutes beyond the single mute_rule_id handled by /review
      if (activeActionTab === 'fp' && targetProfile) {
        const extraRules = selectedRulesToMute.slice(1);
        if (extraRules.length > 0) {
          await api.updateProfile(targetProfile.id, {
            muted_rule_ids: Array.from(
              new Set([...(targetProfile.muted_rule_ids || []), ...selectedRulesToMute])
            ),
          });
        }
        if (selectedRulesToMute.length > 0 || needsWeightUpdate) {
          onProfileUpdated?.();
        }
      }

      setActionMessage({
        type: 'success',
        text:
          activeActionTab === 'fp'
            ? 'Marked as false positive and updated refinement rules.'
            : 'Confirmed threat and added to attack corpus.',
      });
      onReviewSubmitted(res.event);
      closeTimerRef.current = window.setTimeout(() => {
        closeTimerRef.current = null;
        dialogRef.current?.close();
      }, 800);
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: `Failed to submit review: ${String(err)}`,
      });
    } finally {
      setIsSubmitting(false);
    }
  };

  const normalizedPrompt = event?.normalized_prompt ?? '';
  const promptChanged = rawPrompt !== normalizedPrompt;
  const rawLen = event?.normalization?.raw_chars ?? rawPrompt.length;
  const normLen = event?.normalization?.normalized_chars ?? normalizedPrompt.length;
  const flags = event?.normalization?.obfuscation_flags || event?.normalization_flags || [];
  const passes = event?.normalization?.passes_executed ?? 1;

  const topMalicious = event?.vector_matches?.find((v) => v.polarity === 'malicious');
  const topBenign = event?.vector_matches?.find((v) => v.polarity === 'benign');
  const benignSuppressed =
    Boolean(topBenign) &&
    (topBenign?.similarity ?? 0) >= 0.85 &&
    (!topMalicious || (topBenign?.similarity ?? 0) > (topMalicious?.similarity ?? 0) + 0.05);

  return (
    <dialog
      ref={dialogRef}
      className="drawer-dialog"
      aria-labelledby="drawer-event-title"
      {...({ closedby: 'any' } as React.DialogHTMLAttributes<HTMLDialogElement>)}
    >
      {event && (
        <>
          <header className="drawer-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', minWidth: 0 }}>
              <span className={`tag ${verdictTagClass(event.verdict)}`}>
                {event.verdict}
              </span>
              <div style={{ minWidth: 0 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <h2
                    id="drawer-event-title"
                    className="mono"
                    style={{
                      fontSize: '0.86rem',
                      fontWeight: 600,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {event.id}
                  </h2>
                  {event.review_status === 'false_positive' && (
                    <span className="tag tag-pass">False positive</span>
                  )}
                  {event.review_status === 'confirmed_threat' && (
                    <span className="tag tag-block">Confirmed</span>
                  )}
                </div>
                <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                  {formatTime(event.created_at)} · {formatPromptCategory(event.prompt_category)} · {formatCategory(event.primary_category)} · Risk {(event.risk_score ?? 0).toFixed(2)} ·{' '}
                  {event.profile_name} · {event.latency_ms?.toFixed(1)} ms
                </div>
              </div>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => dialogRef.current?.close()}
              aria-label="Close inspector"
            >
              <X size={16} aria-hidden="true" />
            </button>
          </header>

          <div className="drawer-body">
            <section className="drawer-section">
              <div className="drawer-section-heading">
                <span>Prompt</span>
                <span className="mono tabular" style={{ fontWeight: 400, color: 'var(--text-muted)' }}>
                  {rawLen} chars{promptChanged ? ` → ${normLen} normalized` : ''} · {passes} pass{passes === 1 ? '' : 'es'}
                </span>
              </div>

              {flags.length > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                  {flags.map((flag) => (
                    <span key={flag} className="tag tag-warn">
                      {flag}
                    </span>
                  ))}
                </div>
              )}

              {promptChanged ? (
                <div className="diff-grid">
                  <div>
                    <div className="diff-label">Raw input</div>
                    <div className="code-block">{rawPrompt}</div>
                  </div>
                  <div>
                    <div className="diff-label">Normalized</div>
                    <div className="code-block">{normalizedPrompt}</div>
                  </div>
                </div>
              ) : (
                <div className="code-block">{rawPrompt}</div>
              )}
            </section>

            <section className="drawer-section">
              <div className="drawer-section-heading">
                <span>Matched Rules</span>
                <span className="mono tabular" style={{ fontWeight: 400, color: 'var(--text-muted)' }}>
                  {event.matched_signals?.length ?? 0}
                </span>
              </div>

              {!event.matched_signals || event.matched_signals.length === 0 ? (
                <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                  No blacklist patterns matched.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                  {event.matched_signals.map((signal, idx) => (
                    <div key={`${signal.rule_id}-${idx}`} className="signal-row">
                      <div className="signal-row-head">
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                          <strong className="mono" style={{ color: 'var(--block)', fontSize: '0.82rem' }}>
                            {signal.rule_id}
                          </strong>
                          <span style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                            {formatCategory(signal.category)}
                          </span>
                        </div>
                        <span className="mono tabular" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          sev {signal.severity.toFixed(2)} · wt {signal.weighted_score.toFixed(2)}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        {signal.description}
                      </div>
                      {signal.matched_excerpt && (
                        <div className="matched-excerpt">{signal.matched_excerpt}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="drawer-section">
              <div className="drawer-section-heading">
                <span>Vector Matches</span>
              </div>

              {!topMalicious && !topBenign ? (
                <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                  No vector prototypes exceeded the match threshold.
                </div>
              ) : (
                <div className={topMalicious && topBenign ? 'diff-grid' : undefined} style={{ display: 'grid', gap: '0.6rem' }}>
                  {topMalicious && (
                    <div className="signal-row">
                      <div className="signal-row-head">
                        <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--block)' }}>
                          Malicious match
                        </span>
                        <span className="mono tabular" style={{ fontSize: '0.78rem', color: 'var(--block)' }}>
                          {(topMalicious.similarity ?? 0).toFixed(3)}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                        {formatCategory(topMalicious.category)}
                      </div>
                      <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                        “{topMalicious.text}”
                      </div>
                    </div>
                  )}

                  {topBenign && (
                    <div className="signal-row">
                      <div className="signal-row-head">
                        <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--pass)' }}>
                          Benign anchor
                        </span>
                        <span className="mono tabular" style={{ fontSize: '0.78rem', color: 'var(--pass)' }}>
                          {(topBenign.similarity ?? 0).toFixed(3)}
                        </span>
                      </div>
                      <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                        “{topBenign.text}”
                      </div>
                    </div>
                  )}
                </div>
              )}

              {benignSuppressed && (
                <div className="alert-bar success">
                  <span>Benign suppression active (similarity &gt; 0.85 suppressed alert).</span>
                </div>
              )}
            </section>

            {event.topic_matches && event.topic_matches.length > 0 && (
              <section className="drawer-section">
                <div className="drawer-section-heading">
                  <span>Topic Policy Matches</span>
                  <span className="panel-meta tabular">{event.topic_matches.length} topic(s)</span>
                </div>
                <div className="stack-sm">
                  {event.topic_matches.map((tm) => (
                    <div key={`${tm.topic_id}-${tm.slug}`} className="signal-row">
                      <div className="signal-row-head">
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                          <strong style={{ fontSize: '0.82rem' }}>{tm.name}</strong>
                          <span className={`tag ${tm.kind === 'restricted' ? 'tag-block' : 'tag-pass'}`}>
                            {tm.kind}
                          </span>
                          <span className={`tag ${tm.suppressed ? 'tag-neutral' : tm.band === 'clear' ? 'tag-block' : 'tag-warn'}`}>
                            {tm.suppressed ? 'suppressed' : tm.band}
                          </span>
                          <span className="tag tag-neutral">{tm.matched_by}</span>
                        </div>
                        <span className="mono tabular" style={{ fontSize: '0.76rem' }}>
                          sim {(tm.similarity ?? 0).toFixed(2)} · neg {(tm.counter_similarity ?? 0).toFixed(2)} · thr {(tm.threshold ?? 0).toFixed(2)}
                        </span>
                      </div>
                      {tm.judge_verdict && (
                        <div className="panel-meta" style={{ marginTop: '0.25rem' }}>
                          Judge: {tm.judge_verdict}
                          {tm.judge_reason ? ` — ${tm.judge_reason}` : ''}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
                {event.refusal_message && (
                  <div className="panel-meta" style={{ marginTop: '0.35rem', color: 'var(--text-primary)' }}>
                    Refusal served: “{event.refusal_message}”
                  </div>
                )}
              </section>
            )}

            <section className="drawer-section" style={{ borderTop: '1px solid var(--border)', paddingTop: '1.1rem' }}>
              <div className="drawer-section-heading">
                <span>Analyst Review</span>
              </div>

              <div className="segmented" style={{ width: '100%' }}>
                <button
                  type="button"
                  className={`seg-btn ${activeActionTab === 'fp' ? 'active' : ''}`}
                  aria-pressed={activeActionTab === 'fp'}
                  style={{ flex: 1 }}
                  onClick={() => {
                    setActiveActionTab('fp');
                    setConfirmingSubmit(false);
                  }}
                >
                  Mark False Positive
                </button>
                <button
                  type="button"
                  className={`seg-btn ${activeActionTab === 'threat' ? 'active' : ''}`}
                  aria-pressed={activeActionTab === 'threat'}
                  style={{ flex: 1 }}
                  onClick={() => {
                    setActiveActionTab('threat');
                    setConfirmingSubmit(false);
                  }}
                >
                  Confirm Threat
                </button>
              </div>

              {activeActionTab === 'fp' ? (
                <div className="stack-md">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={!isHashOnlyPrompt && addAsBenignAnchor}
                      disabled={isHashOnlyPrompt}
                      onChange={(e) => setAddAsBenignAnchor(e.target.checked)}
                    />
                    <span>Add normalized prompt as a benign vector anchor</span>
                  </label>
                  {isHashOnlyPrompt && (
                    <span className="panel-meta">
                      Vector anchoring is unavailable because this event was stored in hash-only mode without raw text.
                    </span>
                  )}

                  {event.matched_signals?.length > 0 && (
                    <div className="form-group">
                      <span className="form-label">Mute rule in {event.profile_name}</span>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                        {event.matched_signals.map((s) => (
                          <label
                            key={s.rule_id}
                            className="filter-toggle"
                            style={{ fontSize: '0.76rem', gap: '0.35rem' }}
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

                  {targetProfile && event.primary_category !== 'benign' && (
                    <div className="form-group">
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={attenuateCategory}
                          onChange={(e) => setAttenuateCategory(e.target.checked)}
                        />
                        <span>
                          Set {formatCategory(event.primary_category)} weight in {targetProfile.name}
                        </span>
                      </label>
                      {attenuateCategory && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', paddingLeft: '1.4rem' }}>
                          <input
                            type="range"
                            min="0.0"
                            max="1.5"
                            step="0.05"
                            aria-label={`Category weight multiplier for ${formatCategory(event.primary_category)}`}
                            className="form-range"
                            style={{ maxWidth: 180 }}
                            value={attenuatedWeight}
                            onChange={(e) => setAttenuatedWeight(parseFloat(e.target.value))}
                          />
                          <span className="mono tabular" style={{ fontSize: '0.8rem' }}>
                            {attenuatedWeight.toFixed(2)}×
                          </span>
                        </div>
                      )}
                    </div>
                  )}

                  {event.topic_matches && event.topic_matches.length > 0 && (
                    <div className="form-group">
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={!isHashOnlyPrompt && refineTopicSample}
                          disabled={isHashOnlyPrompt}
                          onChange={(e) => setRefineTopicSample(e.target.checked)}
                        />
                        <span>Add prompt as counter-example to suppress false topic match</span>
                      </label>
                      {!isHashOnlyPrompt && refineTopicSample && (
                        <select
                          className="select-control"
                          aria-label="Target topic for counter-example"
                          value={topicRefineTarget}
                          onChange={(e) => setTopicRefineTarget(e.target.value)}
                          style={{ marginTop: '0.35rem' }}
                        >
                          {event.topic_matches.map((tm) => (
                            <option key={tm.topic_id} value={tm.topic_id}>
                              {tm.name} ({tm.slug})
                            </option>
                          ))}
                        </select>
                      )}
                    </div>
                  )}

                  <input
                    type="text"
                    placeholder="Optional review notes..."
                    aria-label="Review notes"
                    className="input-control"
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />

                  {confirmingSubmit && activeActionTab === 'fp' && pendingDbChanges.length > 0 ? (
                    <ConfirmBar
                      prompt={`Apply database changes: ${pendingDbChanges.join('; ')}?`}
                      confirmLabel="Confirm & Apply"
                      confirmVariant="pass"
                      busy={isSubmitting}
                      onConfirm={handleSubmitReview}
                      onCancel={() => setConfirmingSubmit(false)}
                    />
                  ) : (
                    <div>
                      <button
                        type="button"
                        className="btn btn-pass"
                        onClick={handleReviewTrigger}
                        disabled={isSubmitting}
                      >
                        {isSubmitting ? 'Applying...' : 'Submit False Positive'}
                      </button>
                    </div>
                  )}
                </div>
              ) : (
                <div className="stack-md">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={!isHashOnlyPrompt && addToAttackCorpus}
                      disabled={isHashOnlyPrompt}
                      onChange={(e) => setAddToAttackCorpus(e.target.checked)}
                    />
                    <span>Add prompt to attack prototype corpus</span>
                  </label>
                  {isHashOnlyPrompt && (
                    <span className="panel-meta">
                      Corpus anchoring is unavailable because this event was stored in hash-only mode without raw text.
                    </span>
                  )}

                  {event.topic_matches && event.topic_matches.length > 0 && (
                    <div className="form-group">
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={!isHashOnlyPrompt && refineTopicSample}
                          disabled={isHashOnlyPrompt}
                          onChange={(e) => setRefineTopicSample(e.target.checked)}
                        />
                        <span>Add prompt as positive example to strengthen topic matching</span>
                      </label>
                      {!isHashOnlyPrompt && refineTopicSample && (
                        <select
                          className="select-control"
                          aria-label="Target topic for positive example"
                          value={topicRefineTarget}
                          onChange={(e) => setTopicRefineTarget(e.target.value)}
                          style={{ marginTop: '0.35rem' }}
                        >
                          {event.topic_matches.map((tm) => (
                            <option key={tm.topic_id} value={tm.topic_id}>
                              {tm.name} ({tm.slug})
                            </option>
                          ))}
                        </select>
                      )}
                    </div>
                  )}

                  <input
                    type="text"
                    placeholder="Optional threat notes..."
                    aria-label="Threat review notes"
                    className="input-control"
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />

                  {confirmingSubmit && activeActionTab === 'threat' && pendingDbChanges.length > 0 ? (
                    <ConfirmBar
                      prompt={`Apply database changes: ${pendingDbChanges.join('; ')}?`}
                      confirmLabel="Confirm & Apply"
                      confirmVariant="danger"
                      busy={isSubmitting}
                      onConfirm={handleSubmitReview}
                      onCancel={() => setConfirmingSubmit(false)}
                    />
                  ) : (
                    <div>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={handleReviewTrigger}
                        disabled={isSubmitting}
                      >
                        {isSubmitting ? 'Confirming...' : 'Confirm Threat'}
                      </button>
                    </div>
                  )}
                </div>
              )}

              {actionMessage && (
                <div className={`alert-bar ${actionMessage.type}`} role="status">
                  <span>{actionMessage.text}</span>
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </dialog>
  );
};
