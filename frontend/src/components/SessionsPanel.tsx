import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ChevronRight, ExternalLink, RefreshCw, RotateCcw, Trash2, X } from 'lucide-react';
import { api } from '../api/client';
import { SecurityEvent, SessionSnapshot } from '../types';
import { formatCategory, formatTime } from '../utils/format';
import { ConfirmBar } from './ConfirmBar';

interface SessionsPanelProps {
  events?: SecurityEvent[];
  onSelectEvent?: (ev: SecurityEvent) => void;
}

function formatAge(secs: number): string {
  if (secs < 60) return `${secs}s ago`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return rem > 0 ? `${mins}m ${rem}s ago` : `${mins}m ago`;
}

export const SessionsPanel: React.FC<SessionsPanelProps> = ({
  events = [],
  onSelectEvent,
}) => {
  const [enabled, setEnabled] = useState<boolean>(true);
  const [windowSecs, setWindowSecs] = useState<number>(300);
  const [sessions, setSessions] = useState<SessionSnapshot[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [confirmingClearAll, setConfirmingClearAll] = useState<boolean>(false);
  const [selectedActorKey, setSelectedActorKey] = useState<string | null>(null);
  const [fetchedEvents, setFetchedEvents] = useState<Record<string, SecurityEvent>>({});
  const [loadingEvents, setLoadingEvents] = useState<boolean>(false);
  const attemptedEventIdsRef = React.useRef<Set<string>>(new Set());

  const loadSessions = useCallback(async () => {
    setError(null);
    try {
      const res = await api.getSessions();
      setEnabled(res.enabled);
      setWindowSecs(res.window_secs);
      setSessions(res.sessions);
    } catch (err) {
      setError(`Failed to load sessions: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSessions();
    const timer = setInterval(loadSessions, 5000);
    return () => clearInterval(timer);
  }, [loadSessions]);

  const eventsById = useMemo(() => {
    const map: Record<string, SecurityEvent> = { ...fetchedEvents };
    for (const ev of events) {
      map[ev.id] = ev;
    }
    return map;
  }, [events, fetchedEvents]);

  const selectedSession = useMemo(
    () => sessions.find((s) => s.actor_key === selectedActorKey) ?? null,
    [sessions, selectedActorKey]
  );

  useEffect(() => {
    if (!selectedSession) return;
    const missingIds = selectedSession.turns
      .map((t) => t.event_id)
      .filter(
        (id): id is string =>
          Boolean(id) && !eventsById[id!] && !attemptedEventIdsRef.current.has(id!)
      );

    if (missingIds.length === 0) return;
    for (const id of missingIds) {
      attemptedEventIdsRef.current.add(id);
    }

    let cancelled = false;
    setLoadingEvents(true);
    Promise.all(
      missingIds.map((id) =>
        api
          .getEvent(id)
          .then((ev) => [id, ev] as const)
          .catch(() => null)
      )
    ).then((results) => {
      if (cancelled) return;
      const updates: Record<string, SecurityEvent> = {};
      for (const item of results) {
        if (item) updates[item[0]] = item[1];
      }
      if (Object.keys(updates).length > 0) {
        setFetchedEvents((prev) => ({ ...prev, ...updates }));
      }
      setLoadingEvents(false);
    });

    return () => {
      cancelled = true;
    };
  }, [selectedSession, eventsById]);

  const handleReset = async (e: React.MouseEvent, actorKey: string) => {
    e.stopPropagation();
    setBusyKey(actorKey);
    try {
      await api.resetSession(actorKey);
      if (selectedActorKey === actorKey) {
        setSelectedActorKey(null);
      }
      await loadSessions();
    } catch (err) {
      setError(`Failed to reset session ${actorKey}: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleClearAll = async () => {
    setConfirmingClearAll(false);
    setBusyKey('__all__');
    try {
      await api.clearSessions();
      setSelectedActorKey(null);
      await loadSessions();
    } catch (err) {
      setError(`Failed to clear sessions: ${String(err)}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleInspectTurnEvent = async (eventId: string) => {
    if (!onSelectEvent) return;
    const cached = eventsById[eventId];
    if (cached) {
      onSelectEvent(cached);
      return;
    }
    try {
      const ev = await api.getEvent(eventId);
      setFetchedEvents((prev) => ({ ...prev, [eventId]: ev }));
      onSelectEvent(ev);
    } catch (err) {
      setError(`Failed to load request ${eventId}: ${String(err)}`);
    }
  };

  return (
    <div className="stack-lg">
      <section className="table-container" aria-label="Multi-turn session scores">
        <div className="table-toolbar">
          <div>
            <h2 className="panel-title">Multi-Turn Sessions</h2>
            <p className="panel-meta tabular">
              {enabled
                ? `Sliding window: ${windowSecs}s · ${sessions.length} active ${sessions.length === 1 ? 'session' : 'sessions'} · Click a row to inspect linked requests and history`
                : 'Session tracking is disabled in Settings.'}
            </p>
          </div>

          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={loadSessions}
              disabled={loading}
            >
              <RefreshCw size={14} className={loading ? 'spin' : ''} aria-hidden="true" />
              Refresh
            </button>
            {sessions.length > 0 && !confirmingClearAll && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setConfirmingClearAll(true)}
                disabled={busyKey === '__all__'}
              >
                <Trash2 size={14} aria-hidden="true" />
                Clear All
              </button>
            )}
          </div>
        </div>

        {confirmingClearAll && (
          <div style={{ padding: '0.75rem 1rem', borderBottom: '1px solid var(--border)' }}>
            <ConfirmBar
              prompt={`Clear all ${sessions.length} active multi-turn session windows?`}
              confirmLabel="Confirm Clear All"
              confirmVariant="danger"
              busy={busyKey === '__all__'}
              onConfirm={handleClearAll}
              onCancel={() => setConfirmingClearAll(false)}
            />
          </div>
        )}

        {error && (
          <div style={{ padding: '0.75rem 1rem', borderBottom: '1px solid var(--border)' }}>
            <div className="alert-bar error" role="alert">
              <span>{error}</span>
            </div>
          </div>
        )}

        {!loading && sessions.length === 0 ? (
          <div className="panel-meta" style={{ padding: '2.5rem 1.25rem', textAlign: 'center' }}>
            No active multi-turn sessions in the current {windowSecs}s window.
            <br />
            Sessions appear automatically for multi-turn chats or when requests include{' '}
            <code>metadata.session_id</code>, <code>metadata.user_id</code>,{' '}
            <code>metadata.source_ip</code>, OpenAI <code>user</code>, or <code>X-Session-Id</code>.
          </div>
        ) : (
          <div className="table-scroll" role="region" aria-label="Active multi-turn sessions" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Actor / Session</th>
                  <th scope="col">Status</th>
                  <th scope="col">Turns</th>
                  <th scope="col">Probing / Blocked</th>
                  <th scope="col">Cumulative Risk</th>
                  <th scope="col">Turn Scores</th>
                  <th scope="col">Last Seen</th>
                  <th scope="col" style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => {
                  const threadPreview = s.turns[0]?.preview || s.turns[s.turns.length - 1]?.preview;
                  const isSelected = selectedActorKey === s.actor_key;
                  const riskColor = s.escalated
                    ? 'var(--block)'
                    : s.probing_turns > 0
                    ? 'var(--warn)'
                    : 'var(--text-primary)';
                  return (
                    <tr
                      key={s.actor_key}
                      className={`clickable-row ${isSelected ? 'selected' : ''}`}
                      onClick={() =>
                        setSelectedActorKey((prev) =>
                          prev === s.actor_key ? null : s.actor_key
                        )
                      }
                    >
                      <td>
                        <button
                          type="button"
                          className="row-open-btn"
                          aria-expanded={isSelected}
                          aria-label={`Inspect session history for ${s.actor_key}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedActorKey((prev) =>
                              prev === s.actor_key ? null : s.actor_key
                            );
                          }}
                        >
                          <ChevronRight
                            size={14}
                            aria-hidden="true"
                            style={{
                              transform: isSelected ? 'rotate(90deg)' : 'none',
                              transition: 'transform 120ms ease',
                              flexShrink: 0,
                            }}
                          />
                          <code className="mono">{s.actor_key}</code>
                        </button>
                        {threadPreview && (
                          <div
                            className="panel-meta"
                            style={{
                              maxWidth: '240px',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              paddingLeft: '1.3rem',
                            }}
                            title={threadPreview}
                          >
                            {threadPreview}
                          </div>
                        )}
                      </td>
                      <td>
                        {s.escalated ? (
                          <span className="tag tag-block">Escalated</span>
                        ) : s.probing_turns > 0 ? (
                          <span className="tag tag-warn">Probing</span>
                        ) : (
                          <span className="tag tag-pass">Normal</span>
                        )}
                      </td>
                      <td className="mono tabular">{s.turn_count}</td>
                      <td className="mono tabular">
                        {s.probing_turns} / {s.blocked_turns}
                      </td>
                      <td className="mono tabular" style={{ color: riskColor, fontWeight: 600 }}>
                        {s.cumulative_risk.toFixed(2)}
                      </td>
                      <td>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
                          {s.turns.map((t, idx) => (
                            <span
                              key={idx}
                              className={`tag tabular ${
                                t.blocked
                                  ? 'tag-block'
                                  : t.risk_score >= 0.25
                                    ? 'tag-warn'
                                    : 'tag-pass'
                              }`}
                              title={`Turn ${idx + 1}: risk ${t.risk_score.toFixed(2)} (${formatAge(t.age_secs)})${t.blocked ? ' · blocked' : ''}${t.preview ? ` — ${t.preview}` : ''}`}
                            >
                              {t.risk_score.toFixed(2)}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="mono tabular panel-meta">{formatAge(s.last_seen_secs_ago)}</td>
                      <td onClick={(e) => e.stopPropagation()} style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={(e) => handleReset(e, s.actor_key)}
                          disabled={busyKey === s.actor_key}
                          aria-label={`Reset session ${s.actor_key}`}
                          title="Reset this session's sliding window"
                        >
                          <RotateCcw size={14} aria-hidden="true" />
                          Reset
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedSession && (
        <section
          className="surface surface-padded stack-md"
          aria-label={`Session details for ${selectedSession.actor_key}`}
        >
          <div className="panel-header" style={{ marginBottom: 0 }}>
            <div>
              <h3 className="panel-title">
                Session History · <code>{selectedSession.actor_key}</code>
              </h3>
              <p className="panel-meta tabular">
                {selectedSession.turn_count}{' '}
                {selectedSession.turn_count === 1 ? 'turn' : 'turns'} ·{' '}
                {selectedSession.probing_turns} probing · {selectedSession.blocked_turns} blocked ·
                cumulative risk {selectedSession.cumulative_risk.toFixed(2)}
                {loadingEvents ? ' · loading linked requests…' : ''}
              </p>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setSelectedActorKey(null)}
              aria-label="Close session history"
            >
              <X size={14} aria-hidden="true" />
              Close
            </button>
          </div>

          <div className="stack-sm">
            {selectedSession.turns.map((t, idx) => {
              const linked = t.event_id ? eventsById[t.event_id] : undefined;
              const promptText = linked?.raw_prompt || t.preview || '(no prompt text)';
              return (
                <div
                  key={`${selectedSession.actor_key}-${idx}`}
                  className="signal-row"
                  style={{ gap: '0.5rem' }}
                >
                  <div className="signal-row-head" style={{ flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <strong className="tabular">Turn {idx + 1}</strong>
                      <span
                        className={`tag tabular ${
                          t.blocked
                            ? 'tag-block'
                            : t.risk_score >= 0.25
                              ? 'tag-warn'
                              : 'tag-pass'
                        }`}
                      >
                        {t.blocked ? 'BLOCKED' : t.risk_score >= 0.25 ? 'PROBING' : 'PASSED'} ·{' '}
                        {t.risk_score.toFixed(2)}
                      </span>
                      {linked && (
                        <>
                          <span className="tag tag-neutral">{formatCategory(linked.primary_category)}</span>
                          <span className="panel-meta mono tabular">
                            {linked.profile_name} · {linked.latency_ms.toFixed(1)} ms ·{' '}
                            {formatTime(linked.created_at)}
                          </span>
                        </>
                      )}
                      {!linked && (
                        <span className="panel-meta mono tabular">{formatAge(t.age_secs)}</span>
                      )}
                    </div>

                    {t.event_id && onSelectEvent && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => handleInspectTurnEvent(t.event_id!)}
                      >
                        <ExternalLink size={13} aria-hidden="true" />
                        Inspect Request
                      </button>
                    )}
                  </div>

                  <div className="code-block">{promptText}</div>

                  {linked && linked.matched_signals.length > 0 && (
                    <div
                      style={{
                        display: 'flex',
                        flexWrap: 'wrap',
                        gap: '0.35rem',
                      }}
                    >
                      {linked.matched_signals.map((sig, sIdx) => (
                        <span
                          key={`${sig.rule_id}-${sIdx}`}
                          className="tag tag-warn tabular"
                          title={sig.description}
                        >
                          {sig.rule_id} ({sig.weighted_score.toFixed(2)})
                        </span>
                      ))}
                    </div>
                  )}

                  {t.event_id && (
                    <div className="panel-meta" style={{ fontSize: '0.75rem' }}>
                      Request ID: <code>{t.event_id}</code>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
};
