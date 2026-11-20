import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ChevronRight, ExternalLink, RefreshCw, RotateCcw, Trash2, X } from 'lucide-react';
import { api } from '../api/client';
import { SecurityEvent, SessionSnapshot } from '../types';
import { formatCategory, formatTime } from '../utils/format';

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
  const [selectedActorKey, setSelectedActorKey] = useState<string | null>(null);
  const [fetchedEvents, setFetchedEvents] = useState<Record<string, SecurityEvent>>({});
  const [loadingEvents, setLoadingEvents] = useState<boolean>(false);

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
      .filter((id): id is string => Boolean(id) && !eventsById[id!]);

    if (missingIds.length === 0) return;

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
      <section className="surface surface-padded stack-md" aria-label="Multi-turn session scores">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Multi-Turn Sessions</h2>
            <p className="panel-meta">
              {enabled
                ? `Sliding window: ${windowSecs}s · ${sessions.length} active ${sessions.length === 1 ? 'session' : 'sessions'} · Click a row to inspect linked requests and history`
                : 'Session tracking is disabled in Settings.'}
            </p>
          </div>

          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={loadSessions}
              disabled={loading}
            >
              <RefreshCw size={14} className={loading ? 'spin' : ''} aria-hidden="true" />
              Refresh
            </button>
            {sessions.length > 0 && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleClearAll}
                disabled={busyKey === '__all__'}
              >
                <Trash2 size={14} aria-hidden="true" />
                Clear All
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="alert-bar error" role="alert">
            <span>{error}</span>
          </div>
        )}

        {!loading && sessions.length === 0 ? (
          <div className="panel-meta" style={{ padding: '2.5rem 0', textAlign: 'center' }}>
            No active multi-turn sessions in the current {windowSecs}s window.
            <br />
            Sessions appear automatically for multi-turn chats or when requests include{' '}
            <code>metadata.session_id</code>, <code>metadata.user_id</code>,{' '}
            <code>metadata.source_ip</code>, OpenAI <code>user</code>, or <code>X-Session-Id</code>.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Actor / Session</th>
                  <th>Status</th>
                  <th>Turns</th>
                  <th>Probing / Blocked</th>
                  <th>Cumulative Risk</th>
                  <th>Turn Scores</th>
                  <th>Last Seen</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => {
                  const threadPreview = s.turns[0]?.preview || s.turns[s.turns.length - 1]?.preview;
                  const isSelected = selectedActorKey === s.actor_key;
                  return (
                    <tr
                      key={s.actor_key}
                      onClick={() =>
                        setSelectedActorKey((prev) =>
                          prev === s.actor_key ? null : s.actor_key
                        )
                      }
                      style={{
                        cursor: 'pointer',
                        backgroundColor: isSelected ? 'rgba(59, 130, 246, 0.08)' : undefined,
                      }}
                    >
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                          <ChevronRight
                            size={14}
                            aria-hidden="true"
                            style={{
                              transform: isSelected ? 'rotate(90deg)' : 'none',
                              transition: 'transform 120ms ease',
                              flexShrink: 0,
                            }}
                          />
                          <code>{s.actor_key}</code>
                        </div>
                        {threadPreview && (
                          <div
                            className="panel-meta"
                            style={{
                              maxWidth: '240px',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              paddingLeft: '1.15rem',
                            }}
                            title={threadPreview}
                          >
                            {threadPreview}
                          </div>
                        )}
                      </td>
                      <td>
                        {s.escalated ? (
                          <span className="badge badge-blocked">Escalated</span>
                        ) : s.probing_turns > 0 ? (
                          <span className="badge badge-review">Probing</span>
                        ) : (
                          <span className="badge badge-allowed">Normal</span>
                        )}
                      </td>
                      <td>{s.turn_count}</td>
                      <td>
                        {s.probing_turns} / {s.blocked_turns}
                      </td>
                      <td>
                        <strong>{s.cumulative_risk.toFixed(2)}</strong>
                      </td>
                      <td>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
                          {s.turns.map((t, idx) => (
                            <span
                              key={idx}
                              className={`badge ${
                                t.blocked
                                  ? 'badge-blocked'
                                  : t.risk_score >= 0.25
                                    ? 'badge-review'
                                    : 'badge-allowed'
                              }`}
                              title={`Turn ${idx + 1}: risk ${t.risk_score.toFixed(2)} (${formatAge(t.age_secs)})${t.blocked ? ' · blocked' : ''}${t.preview ? ` — ${t.preview}` : ''}`}
                            >
                              {t.risk_score.toFixed(2)}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="panel-meta">{formatAge(s.last_seen_secs_ago)}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={(e) => handleReset(e, s.actor_key)}
                          disabled={busyKey === s.actor_key}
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
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                Session History · <code>{selectedSession.actor_key}</code>
              </h3>
              <p className="panel-meta">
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
                  className="surface surface-padded"
                  style={{
                    border: '1px solid var(--border-subtle, rgba(148, 163, 184, 0.2))',
                    padding: '0.85rem 1rem',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '0.75rem',
                      flexWrap: 'wrap',
                      marginBottom: '0.45rem',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                      <strong>Turn {idx + 1}</strong>
                      <span
                        className={`badge ${
                          t.blocked
                            ? 'badge-blocked'
                            : t.risk_score >= 0.25
                              ? 'badge-review'
                              : 'badge-allowed'
                        }`}
                      >
                        {t.blocked ? 'BLOCKED' : t.risk_score >= 0.25 ? 'PROBING' : 'PASSED'} ·{' '}
                        {t.risk_score.toFixed(2)}
                      </span>
                      {linked && (
                        <>
                          <span className="badge">{formatCategory(linked.primary_category)}</span>
                          <span className="panel-meta">
                            {linked.profile_name} · {linked.latency_ms.toFixed(1)}ms ·{' '}
                            {formatTime(linked.created_at)}
                          </span>
                        </>
                      )}
                      {!linked && (
                        <span className="panel-meta">{formatAge(t.age_secs)}</span>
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

                  <div
                    style={{
                      fontFamily: 'var(--font-mono, monospace)',
                      fontSize: '0.85rem',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                    }}
                  >
                    {promptText}
                  </div>

                  {linked && linked.matched_signals.length > 0 && (
                    <div
                      style={{
                        display: 'flex',
                        flexWrap: 'wrap',
                        gap: '0.35rem',
                        marginTop: '0.5rem',
                      }}
                    >
                      {linked.matched_signals.map((sig, sIdx) => (
                        <span
                          key={`${sig.rule_id}-${sIdx}`}
                          className="badge badge-review"
                          title={sig.description}
                        >
                          {sig.rule_id} ({sig.weighted_score.toFixed(2)})
                        </span>
                      ))}
                    </div>
                  )}

                  {t.event_id && (
                    <div className="panel-meta" style={{ marginTop: '0.35rem', fontSize: '0.75rem' }}>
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
