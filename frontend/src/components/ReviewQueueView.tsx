import React, { useState, useEffect } from 'react';
import { SecurityEvent, RuleStat, ReviewStatus } from '../types';
import { api } from '../api/client';
import {
  ListFilter,
  CheckCircle2,
  AlertOctagon,
  Eye,
  VolumeX,
  Activity,
} from 'lucide-react';

interface ReviewQueueViewProps {
  events: SecurityEvent[];
  activeProfileId?: string;
  onSelectEvent: (event: SecurityEvent) => void;
  onEventUpdated: (event: SecurityEvent) => void;
}

export const ReviewQueueView: React.FC<ReviewQueueViewProps> = ({
  events,
  activeProfileId,
  onSelectEvent,
  onEventUpdated,
}) => {
  const [statusFilter, setStatusFilter] = useState<ReviewStatus>('pending');
  const [ruleStats, setRuleStats] = useState<RuleStat[]>([]);
  const [isLoadingRules, setIsLoadingRules] = useState<boolean>(false);
  const [processingId, setProcessingId] = useState<string | null>(null);
  const [notification, setNotification] = useState<string | null>(null);

  // Fetch rule stats
  const fetchRuleStats = async () => {
    setIsLoadingRules(true);
    try {
      const stats = await api.getRuleStats();
      setRuleStats(stats);
    } catch (err) {
      console.error('Failed to load rule stats', err);
    } finally {
      setIsLoadingRules(false);
    }
  };

  useEffect(() => {
    fetchRuleStats();
  }, []);

  // Filter queue events: flagged for review or length > 500
  const queueEvents = events.filter((ev) => {
    const isPending = ev.review_status === 'pending' || ev.review_status === 'unreviewed';
    if (statusFilter === 'pending') {
      return (Boolean(ev.flagged_for_review) || (ev.raw_prompt?.length ?? 0) > 500) && isPending;
    }
    return ev.review_status === statusFilter;
  });

  // Quick triage handler
  const handleQuickTriage = async (event: SecurityEvent, status: 'false_positive' | 'confirmed_threat') => {
    setProcessingId(event.id);
    try {
      const res = await api.reviewEvent(event.id, {
        review_status: status,
        notes: `Quick triage via Review Queue: ${status}`,
        add_vector_anchor: status === 'false_positive',
      });
      onEventUpdated(res.event);
      setNotification(`Event ${event.id.slice(0, 8)} marked as ${status.replace('_', ' ')}.`);
      setTimeout(() => setNotification(null), 4000);
      fetchRuleStats(); // Refresh rule statistics
    } catch (err) {
      alert(`Error updating event: ${String(err)}`);
    } finally {
      setProcessingId(null);
    }
  };

  // Mute noisy rule directly in active profile
  const handleMuteRule = async (ruleId: string) => {
    if (!activeProfileId) {
      alert('No active profile detected to mute rule in.');
      return;
    }
    try {
      const profiles = await api.getProfiles();
      const current = profiles.find((p) => p.id === activeProfileId);
      if (!current) {
        alert('Could not find active profile.');
        return;
      }
      const updatedMuted = Array.from(new Set([...(current.muted_rule_ids || []), ruleId]));
      await api.updateProfile(activeProfileId, {
        muted_rule_ids: updatedMuted,
      });
      setNotification(`Rule ${ruleId} muted successfully in active profile.`);
      setTimeout(() => setNotification(null), 4000);
      fetchRuleStats();
    } catch (err) {
      alert(`Failed to mute rule: ${String(err)}`);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      {/* Toast Notification */}
      {notification && (
        <div style={{ padding: '0.75rem 1.25rem', backgroundColor: 'var(--accent-indigo-bg)', border: '1px solid var(--accent-indigo-border)', color: 'var(--accent-indigo)', borderRadius: 8, fontSize: '0.85rem' }}>
          {notification}
        </div>
      )}

      {/* Main Review Queue Section */}
      <div className="table-container">
        <div className="table-toolbar">
          <div className="toolbar-group">
            <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)', display: 'flex', alignItems: 'center', gap: 6 }}>
              <ListFilter size={16} /> Flagged Prompts & Length Triage
            </span>
            <div style={{ display: 'flex', gap: 4, marginLeft: 8 }}>
              <button
                className={`filter-btn ${statusFilter === 'pending' ? 'active-flagged' : ''}`}
                onClick={() => setStatusFilter('pending')}
              >
                Pending Review ({events.filter((e) => (Boolean(e.flagged_for_review) || (e.raw_prompt?.length ?? 0) > 500) && (e.review_status === 'pending' || e.review_status === 'unreviewed')).length})
              </button>
              <button
                className={`filter-btn ${statusFilter === 'false_positive' ? 'active' : ''}`}
                onClick={() => setStatusFilter('false_positive')}
              >
                Resolved False Positives
              </button>
              <button
                className={`filter-btn ${statusFilter === 'confirmed_threat' ? 'active' : ''}`}
                onClick={() => setStatusFilter('confirmed_threat')}
              >
                Confirmed Threats
              </button>
            </div>
          </div>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-dim)' }}>
            Showing {queueEvents.length} items
          </span>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 100 }}>Time</th>
                <th style={{ width: 100 }}>Verdict</th>
                <th style={{ width: 110 }}>Risk Score</th>
                <th style={{ width: 100 }}>Length</th>
                <th>Prompt Snippet</th>
                <th style={{ width: 140 }}>Flag Reason</th>
                <th style={{ width: 180, textAlign: 'center' }}>Quick Actions</th>
              </tr>
            </thead>
            <tbody>
              {queueEvents.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '2.5rem', color: 'var(--text-dim)' }}>
                    No prompts in "{statusFilter.replace('_', ' ')}" queue.
                  </td>
                </tr>
              ) : (
                queueEvents.map((ev) => {
                  const isProcessing = processingId === ev.id;
                  const isLength = (ev.raw_prompt?.length ?? 0) > 500;

                  return (
                    <tr key={ev.id}>
                      <td className="mono" style={{ fontSize: '0.75rem' }}>
                        {new Date(ev.created_at).toLocaleTimeString()}
                      </td>
                      <td>
                        <span className={`badge ${ev.verdict === 'PASSED' ? 'badge-passed' : 'badge-blocked'}`}>
                          {ev.verdict}
                        </span>
                      </td>
                      <td>
                        <span className="mono" style={{ color: 'var(--accent-amber)', fontWeight: 600 }}>
                          {(ev.risk_score ?? 0).toFixed(2)}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${isLength ? 'badge-flagged' : 'badge-category'}`}>
                          {ev.raw_prompt?.length ?? 0} chars
                        </span>
                      </td>
                      <td>
                        <span className="prompt-cell" style={{ maxWidth: 320 }} title={ev.raw_prompt}>
                          {ev.raw_prompt}
                        </span>
                      </td>
                      <td style={{ fontSize: '0.75rem' }}>
                        {isLength && <span style={{ color: 'var(--accent-amber)' }}>Soft limit flood • </span>}
                        {ev.matched_signals?.length > 0 ? (
                          <span style={{ color: 'var(--accent-rose)' }}>
                            {ev.matched_signals[0].rule_id}
                          </span>
                        ) : (
                          <span style={{ color: 'var(--text-muted)' }}>Borderline confidence</span>
                        )}
                      </td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                          {statusFilter === 'pending' ? (
                            <>
                              <button
                                className="btn btn-success btn-xs"
                                onClick={() => handleQuickTriage(ev, 'false_positive')}
                                disabled={isProcessing}
                                title="Mark as False Positive (Adds benign vector anchor)"
                              >
                                <CheckCircle2 size={12} /> Mark FP
                              </button>
                              <button
                                className="btn btn-danger btn-xs"
                                onClick={() => handleQuickTriage(ev, 'confirmed_threat')}
                                disabled={isProcessing}
                                title="Confirm as Threat (Adds to attack corpus)"
                              >
                                <AlertOctagon size={12} /> Confirm
                              </button>
                            </>
                          ) : null}
                          <button
                            className="btn btn-secondary btn-xs"
                            onClick={() => onSelectEvent(ev)}
                            title="Inspect details in drawer"
                          >
                            <Eye size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Noisy Rules Diagnostics Panel */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <Activity size={16} className="card-icon" /> Noisy Rules Diagnostics (`rule_stats`)
          </span>
          <button className="btn btn-secondary btn-xs" onClick={fetchRuleStats} disabled={isLoadingRules}>
            Refresh Diagnostics
          </button>
        </div>

        <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>
          Real-time tracking of rule false-positive frequency. Rules with high FP rates can be muted directly in the active risk profile to prevent unnecessary analyst interruptions.
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 140 }}>Rule ID</th>
                <th style={{ width: 160 }}>Category</th>
                <th style={{ width: 100 }}>Triggers</th>
                <th style={{ width: 110 }}>False Positives</th>
                <th style={{ width: 100 }}>FP Rate %</th>
                <th style={{ width: 120 }}>Last Triggered</th>
                <th style={{ width: 120, textAlign: 'center' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {ruleStats.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '1.5rem', color: 'var(--text-dim)' }}>
                    {isLoadingRules ? 'Loading rule diagnostics...' : 'No rule trigger telemetry recorded yet.'}
                  </td>
                </tr>
              ) : (
                ruleStats.map((stat) => {
                  const fpRate =
                    stat.trigger_count > 0
                      ? (stat.false_positive_count / stat.trigger_count) * 100
                      : 0;

                  return (
                    <tr key={stat.rule_id}>
                      <td>
                        <strong className="mono" style={{ color: 'var(--text-main)', fontSize: '0.8rem' }}>
                          {stat.rule_id}
                        </strong>
                      </td>
                      <td>
                        <span className="badge badge-category">{stat.category}</span>
                      </td>
                      <td className="mono">{stat.trigger_count}</td>
                      <td className="mono" style={{ color: stat.false_positive_count > 0 ? 'var(--accent-amber)' : 'inherit' }}>
                        {stat.false_positive_count}
                      </td>
                      <td>
                        <span
                          className="mono"
                          style={{
                            color:
                              fpRate > 30
                                ? 'var(--accent-rose)'
                                : fpRate > 10
                                ? 'var(--accent-amber)'
                                : 'var(--text-muted)',
                            fontWeight: fpRate > 20 ? 700 : 400,
                          }}
                        >
                          {fpRate.toFixed(1)}%
                        </span>
                      </td>
                      <td className="mono" style={{ fontSize: '0.72rem' }}>
                        {stat.last_triggered_at ? new Date(stat.last_triggered_at).toLocaleTimeString() : '—'}
                      </td>
                      <td style={{ textAlign: 'center' }}>
                        <button
                          className="btn btn-danger btn-xs"
                          onClick={() => handleMuteRule(stat.rule_id)}
                          title="Mute rule in active profile"
                        >
                          <VolumeX size={12} /> Mute Rule
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
