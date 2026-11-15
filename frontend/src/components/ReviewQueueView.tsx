import React, { useState, useEffect, useMemo } from 'react';
import { SecurityEvent, RuleStat, ReviewStatus, Verdict } from '../types';
import { api } from '../api/client';
import {
  ALL_CATEGORIES,
  formatCategory,
  formatTime,
  isEventFlagged,
  isEventPendingReview,
  verdictTagClass,
} from '../utils/format';
import {
  Search,
  SlidersHorizontal,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';

const PAGE_SIZE = 10;

type SortField = 'created_at' | 'verdict' | 'risk_score' | 'length' | 'primary_category';
type SortDir = 'asc' | 'desc';
type SeverityFilter = 'ALL' | 'critical' | 'high' | 'medium' | 'low';

function getSeverityLevel(ev: SecurityEvent): Exclude<SeverityFilter, 'ALL'> {
  const score = ev.risk_score ?? 0;
  if (score >= 0.85) return 'critical';
  if (score >= 0.65) return 'high';
  if (score >= 0.4) return 'medium';
  return 'low';
}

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
  const [showFilters, setShowFilters] = useState<boolean>(false);
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | Verdict>('ALL');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('ALL');
  const [ruleFilter, setRuleFilter] = useState<string>('ALL');
  const [startDate, setStartDate] = useState<string>('');
  const [endDate, setEndDate] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [page, setPage] = useState<number>(1);
  const [sortField, setSortField] = useState<SortField>('created_at');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [fetchedPendingEvents, setFetchedPendingEvents] = useState<SecurityEvent[]>([]);
  const [fetchedStatusEvents, setFetchedStatusEvents] = useState<SecurityEvent[]>([]);
  const [isLoadingQueue, setIsLoadingQueue] = useState<boolean>(false);
  const [ruleStats, setRuleStats] = useState<RuleStat[]>([]);
  const [isLoadingRules, setIsLoadingRules] = useState<boolean>(false);
  const [processingId, setProcessingId] = useState<string | null>(null);
  const [confirmAction, setConfirmAction] = useState<
    null | { type: 'fp'; event: SecurityEvent } | { type: 'mute'; ruleId: string }
  >(null);
  const [feedback, setFeedback] = useState<{ type: 'info' | 'error'; text: string } | null>(null);

  const fetchPendingEvents = async () => {
    setIsLoadingQueue(true);
    try {
      const res = await api.getEvents({ flagged: true, limit: 500 });
      setFetchedPendingEvents(res.events || []);
    } catch (err) {
      console.error('Failed to load pending review queue', err);
    } finally {
      setIsLoadingQueue(false);
    }
  };

  const fetchStatusEvents = async (status: ReviewStatus) => {
    if (status === 'pending') {
      await fetchPendingEvents();
      return;
    }
    setIsLoadingQueue(true);
    try {
      const res = await api.getEvents({ review_status: status, limit: 500 });
      setFetchedStatusEvents(res.events || []);
    } catch (err) {
      console.error('Failed to load reviewed events', err);
    } finally {
      setIsLoadingQueue(false);
    }
  };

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
    fetchPendingEvents();
    fetchRuleStats();
  }, []);

  useEffect(() => {
    if (statusFilter !== 'pending') {
      fetchStatusEvents(statusFilter);
    }
  }, [statusFilter]);

  const mergedEvents = useMemo(() => {
    const byId = new Map<string, SecurityEvent>();
    // Layer snapshots then live App events so SSE/drawer edits win cleanly
    fetchedPendingEvents.forEach((ev) => byId.set(ev.id, ev));
    fetchedStatusEvents.forEach((ev) => byId.set(ev.id, ev));
    events.forEach((ev) => byId.set(ev.id, ev));
    return Array.from(byId.values());
  }, [fetchedPendingEvents, fetchedStatusEvents, events]);

  const availableRuleIds = useMemo(() => {
    const ids = new Set<string>();
    ruleStats.forEach((r) => ids.add(r.rule_id));
    mergedEvents.forEach((ev) => ev.matched_signals?.forEach((s) => ids.add(s.rule_id)));
    return Array.from(ids).sort();
  }, [mergedEvents, ruleStats]);

  const pendingCount = useMemo(() => mergedEvents.filter(isEventPendingReview).length, [mergedEvents]);

  const statusEvents = useMemo(() => {
    return mergedEvents.filter((ev) => {
      if (statusFilter === 'pending') return isEventPendingReview(ev);
      return ev.review_status === statusFilter;
    });
  }, [mergedEvents, statusFilter]);

  const activeFacetCount = [
    verdictFilter !== 'ALL',
    categoryFilter !== 'ALL',
    severityFilter !== 'ALL',
    ruleFilter !== 'ALL',
    Boolean(startDate),
    Boolean(endDate),
  ].filter(Boolean).length;

  const filteredQueueEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const startMs = startDate ? new Date(`${startDate}T00:00:00`).getTime() : null;
    const endMs = endDate ? new Date(`${endDate}T23:59:59.999`).getTime() : null;

    const filtered = statusEvents.filter((ev) => {
      if (verdictFilter !== 'ALL' && ev.verdict !== verdictFilter) return false;
      if (categoryFilter !== 'ALL' && ev.primary_category !== categoryFilter) return false;
      if (severityFilter !== 'ALL' && getSeverityLevel(ev) !== severityFilter) return false;
      if (ruleFilter !== 'ALL' && !ev.matched_signals?.some((s) => s.rule_id === ruleFilter)) {
        return false;
      }
      if (startMs !== null || endMs !== null) {
        const ts = new Date(ev.created_at).getTime();
        if (startMs !== null && ts < startMs) return false;
        if (endMs !== null && ts > endMs) return false;
      }
      if (q) {
        const haystack = [
          ev.id,
          ev.raw_prompt,
          ev.verdict,
          ev.primary_category,
          ev.review_status,
          ev.review_notes ?? '',
          ev.profile_name,
          ...(ev.matched_signals?.map((s) => `${s.rule_id} ${s.description}`) ?? []),
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });

    const dir = sortDir === 'asc' ? 1 : -1;
    return [...filtered].sort((a, b) => {
      switch (sortField) {
        case 'verdict':
          return a.verdict.localeCompare(b.verdict) * dir;
        case 'risk_score':
          return ((a.risk_score ?? 0) - (b.risk_score ?? 0)) * dir;
        case 'length':
          return ((a.raw_prompt?.length ?? 0) - (b.raw_prompt?.length ?? 0)) * dir;
        case 'primary_category':
          return a.primary_category.localeCompare(b.primary_category) * dir;
        case 'created_at':
        default:
          return a.created_at.localeCompare(b.created_at) * dir;
      }
    });
  }, [statusEvents, verdictFilter, categoryFilter, severityFilter, ruleFilter, startDate, endDate, searchQuery, sortField, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filteredQueueEvents.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const queueEvents = useMemo(() => {
    const start = (currentPage - 1) * PAGE_SIZE;
    return filteredQueueEvents.slice(start, start + PAGE_SIZE);
  }, [filteredQueueEvents, currentPage]);

  useEffect(() => {
    setPage(1);
  }, [statusFilter, verdictFilter, categoryFilter, severityFilter, ruleFilter, startDate, endDate, searchQuery]);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const getAriaSort = (field: SortField): 'ascending' | 'descending' | undefined => {
    if (sortField !== field) return undefined;
    return sortDir === 'asc' ? 'ascending' : 'descending';
  };

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) return <ArrowUpDown size={11} aria-hidden="true" style={{ opacity: 0.4 }} />;
    return sortDir === 'asc'
      ? <ArrowUp size={11} aria-hidden="true" />
      : <ArrowDown size={11} aria-hidden="true" />;
  };

  const clearFacetFilters = () => {
    setVerdictFilter('ALL');
    setCategoryFilter('ALL');
    setSeverityFilter('ALL');
    setRuleFilter('ALL');
    setStartDate('');
    setEndDate('');
  };

  const showToast = (type: 'info' | 'error', text: string) => {
    setFeedback({ type, text });
    window.setTimeout(() => setFeedback(null), 4000);
  };

  const handleQuickTriage = async (event: SecurityEvent, status: 'false_positive' | 'confirmed_threat') => {
    setConfirmAction(null);
    setProcessingId(event.id);
    try {
      const res = await api.reviewEvent(event.id, {
        review_status: status,
        notes: `Quick triage via Review Queue: ${status}`,
        add_vector_anchor: status === 'false_positive',
      });
      onEventUpdated(res.event);
      setFetchedPendingEvents((prev) => prev.map((item) => (item.id === res.event.id ? res.event : item)));
      setFetchedStatusEvents((prev) => prev.map((item) => (item.id === res.event.id ? res.event : item)));
      showToast('info', `Event ${event.id.slice(0, 8)} marked as ${status.replace('_', ' ')}.`);
      fetchRuleStats();
    } catch (err) {
      showToast('error', `Failed to update event: ${String(err)}`);
    } finally {
      setProcessingId(null);
    }
  };

  const handleMuteRule = async (ruleId: string) => {
    setConfirmAction(null);
    if (!activeProfileId) {
      showToast('error', 'No active profile selected to mute this rule.');
      return;
    }
    try {
      const profiles = await api.getProfiles();
      const current = profiles.find((p) => p.id === activeProfileId);
      if (!current) {
        showToast('error', 'Could not locate the active profile.');
        return;
      }
      const updatedMuted = Array.from(new Set([...(current.muted_rule_ids || []), ruleId]));
      await api.updateProfile(activeProfileId, { muted_rule_ids: updatedMuted });
      showToast('info', `Muted ${ruleId} in "${current.name}".`);
      fetchRuleStats();
    } catch (err) {
      showToast('error', `Failed to mute rule: ${String(err)}`);
    }
  };

  return (
    <div className="stack-lg">
      {feedback && (
        <div className={`alert-bar ${feedback.type}`} role="status">
          <span>{feedback.text}</span>
        </div>
      )}

      {/* Review Queue Table */}
      <section className="table-container" aria-label="Flagged prompt review queue">
        <div className="table-toolbar">
          <div className="toolbar-group">
            <div className="segmented" role="group" aria-label="Review status">
              <button
                type="button"
                className={`seg-btn ${statusFilter === 'pending' ? 'active' : ''}`}
                onClick={() => setStatusFilter('pending')}
              >
                Pending ({pendingCount})
              </button>
              <button
                type="button"
                className={`seg-btn ${statusFilter === 'false_positive' ? 'active' : ''}`}
                onClick={() => setStatusFilter('false_positive')}
              >
                False Positives
              </button>
              <button
                type="button"
                className={`seg-btn ${statusFilter === 'confirmed_threat' ? 'active' : ''}`}
                onClick={() => setStatusFilter('confirmed_threat')}
              >
                Confirmed
              </button>
            </div>

            <button
              type="button"
              className={`filter-toggle ${showFilters || activeFacetCount > 0 ? 'active' : ''}`}
              onClick={() => setShowFilters((s) => !s)}
              aria-expanded={showFilters}
            >
              <SlidersHorizontal size={13} aria-hidden="true" />
              Filters{activeFacetCount > 0 ? ` (${activeFacetCount})` : ''}
            </button>
          </div>

          <div className="toolbar-group">
            <div className="search-wrap">
              <Search size={13} className="search-icon" aria-hidden="true" />
              <input
                type="search"
                placeholder="Search queue..."
                aria-label="Search review queue"
                className="input-control input-search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>
            <span className="panel-meta tabular">{filteredQueueEvents.length} items</span>
          </div>
        </div>

        {showFilters && (
          <div className="table-toolbar-sub">
            <select
              className="select-control"
              value={verdictFilter}
              onChange={(e) => setVerdictFilter(e.target.value as 'ALL' | Verdict)}
              aria-label="Filter by verdict"
            >
              <option value="ALL">All verdicts</option>
              <option value="PASSED">Passed</option>
              <option value="BLOCKED">Blocked</option>
              <option value="REDACTED">Redacted</option>
            </select>

            <select
              className="select-control"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="Filter by category"
            >
              <option value="ALL">All categories</option>
              {ALL_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {formatCategory(cat)}
                </option>
              ))}
            </select>

            <select
              className="select-control"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as SeverityFilter)}
              aria-label="Filter by severity"
            >
              <option value="ALL">All severities</option>
              <option value="critical">Critical (&ge; 0.85)</option>
              <option value="high">High (0.65–0.84)</option>
              <option value="medium">Medium (0.40–0.64)</option>
              <option value="low">Low (&lt; 0.40)</option>
            </select>

            <select
              className="select-control"
              value={ruleFilter}
              onChange={(e) => setRuleFilter(e.target.value)}
              aria-label="Filter by rule ID"
            >
              <option value="ALL">All rules</option>
              {availableRuleIds.map((rid) => (
                <option key={rid} value={rid}>
                  {rid}
                </option>
              ))}
            </select>

            <input
              type="date"
              className="input-control"
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
              aria-label="Start date"
            />
            <input
              type="date"
              className="input-control"
              value={endDate}
              onChange={(e) => setEndDate(e.target.value)}
              aria-label="End date"
            />

            {activeFacetCount > 0 && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={clearFacetFilters}>
                Clear
              </button>
            )}
          </div>
        )}

        <div className="table-scroll" role="region" aria-label="Queue table" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col" aria-sort={getAriaSort('created_at')} style={{ width: 96 }}>
                  <button type="button" className="th-sort-btn" onClick={() => toggleSort('created_at')}>
                    Time {renderSortIcon('created_at')}
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort('verdict')} style={{ width: 92 }}>
                  <button type="button" className="th-sort-btn" onClick={() => toggleSort('verdict')}>
                    Verdict {renderSortIcon('verdict')}
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort('risk_score')} style={{ width: 82 }}>
                  <button type="button" className="th-sort-btn" onClick={() => toggleSort('risk_score')}>
                    Risk {renderSortIcon('risk_score')}
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort('length')} style={{ width: 92 }}>
                  <button type="button" className="th-sort-btn" onClick={() => toggleSort('length')}>
                    Chars {renderSortIcon('length')}
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort('primary_category')} style={{ width: 155 }}>
                  <button type="button" className="th-sort-btn" onClick={() => toggleSort('primary_category')}>
                    Category {renderSortIcon('primary_category')}
                  </button>
                </th>
                <th scope="col">Prompt</th>
                <th scope="col" style={{ width: 145 }}>Reason</th>
                {statusFilter === 'pending' && (
                  <th scope="col" style={{ width: 165, textAlign: 'right' }}>Triage</th>
                )}
              </tr>
            </thead>
            <tbody>
              {isLoadingQueue && queueEvents.length === 0 ? (
                <tr>
                  <td colSpan={statusFilter === 'pending' ? 8 : 7} className="empty-cell">
                    Loading {statusFilter.replace('_', ' ')} items...
                  </td>
                </tr>
              ) : queueEvents.length === 0 ? (
                <tr>
                  <td colSpan={statusFilter === 'pending' ? 8 : 7} className="empty-cell">
                    No items in {statusFilter.replace('_', ' ')} queue.
                  </td>
                </tr>
              ) : (
                queueEvents.map((ev) => {
                  const isProcessing = processingId === ev.id;
                  const len = ev.raw_prompt?.length ?? 0;
                  const overSoft = isEventFlagged(ev) && len > 500;

                  return (
                    <tr
                      key={ev.id}
                      className="clickable-row"
                      onClick={() => onSelectEvent(ev)}
                    >
                      <td className="mono tabular" style={{ fontSize: '0.76rem' }}>
                        {formatTime(ev.created_at)}
                      </td>
                      <td>
                        <span className={`tag ${verdictTagClass(ev.verdict)}`}>
                          {ev.verdict}
                        </span>
                      </td>
                      <td className="mono tabular" style={{ color: 'var(--warn)' }}>
                        {(ev.risk_score ?? 0).toFixed(2)}
                      </td>
                      <td
                        className="mono tabular"
                        style={{ color: overSoft ? 'var(--warn)' : 'var(--text-secondary)' }}
                      >
                        {len.toLocaleString()}
                      </td>
                      <td>{formatCategory(ev.primary_category)}</td>
                      <td>
                        <button
                          type="button"
                          className="row-open-btn"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectEvent(ev);
                          }}
                        >
                          <span className="prompt-cell" style={{ maxWidth: 280 }}>
                            {ev.raw_prompt}
                          </span>
                        </button>
                      </td>
                      <td style={{ fontSize: '0.78rem' }}>
                        {ev.matched_signals?.length > 0 ? (
                          <span className="mono" style={{ color: 'var(--block)' }}>
                            {ev.matched_signals[0].rule_id}
                          </span>
                        ) : overSoft ? (
                          <span style={{ color: 'var(--warn)' }}>Length limit</span>
                        ) : (
                          <span>Borderline score</span>
                        )}
                      </td>
                      {statusFilter === 'pending' && (
                        <td onClick={(e) => e.stopPropagation()} style={{ textAlign: 'right' }}>
                          {confirmAction?.type === 'fp' && confirmAction.event.id === ev.id ? (
                            <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                              <button
                                type="button"
                                className="btn btn-pass btn-sm"
                                aria-label={`Confirm marking event ${ev.id.slice(0, 8)} as false positive and adding benign anchor`}
                                onClick={() => handleQuickTriage(ev, 'false_positive')}
                                disabled={isProcessing}
                              >
                                Confirm FP + Anchor
                              </button>
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => setConfirmAction(null)}
                                disabled={isProcessing}
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                              <button
                                type="button"
                                className="btn btn-pass btn-sm"
                                onClick={() => setConfirmAction({ type: 'fp', event: ev })}
                                disabled={isProcessing}
                              >
                                Mark FP
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger btn-sm"
                                onClick={() => handleQuickTriage(ev, 'confirmed_threat')}
                                disabled={isProcessing}
                              >
                                Confirm
                              </button>
                            </div>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="table-footer">
          <span className="tabular">
            Page {currentPage} of {totalPages}
          </span>
          <div style={{ display: 'flex', gap: '0.35rem' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={currentPage <= 1}
            >
              <ChevronLeft size={13} aria-hidden="true" /> Prev
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={currentPage >= totalPages}
            >
              Next <ChevronRight size={13} aria-hidden="true" />
            </button>
          </div>
        </div>
      </section>

      {/* Rule False-Positive Diagnostics */}
      <section className="table-container" aria-label="Rule false-positive diagnostics">
        <div className="table-toolbar">
          <div>
            <h2 className="panel-title">Noisy Rules</h2>
            <p className="panel-meta">Rules ranked by false-positive frequency across reviewed prompts.</p>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={fetchRuleStats}
            disabled={isLoadingRules}
          >
            {isLoadingRules ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>

        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col" style={{ width: 150 }}>Rule ID</th>
                <th scope="col" style={{ width: 170 }}>Category</th>
                <th scope="col" style={{ width: 100 }}>Triggers</th>
                <th scope="col" style={{ width: 120 }}>False Positives</th>
                <th scope="col" style={{ width: 100 }}>FP Rate</th>
                <th scope="col" style={{ width: 120 }}>Last Triggered</th>
                <th scope="col" style={{ width: 110, textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {ruleStats.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-cell">
                    {isLoadingRules ? 'Loading rule diagnostics...' : 'No rule trigger data recorded yet.'}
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
                      <td className="mono" style={{ color: 'var(--text-primary)', fontWeight: 500 }}>
                        {stat.rule_id}
                      </td>
                      <td>{formatCategory(stat.category)}</td>
                      <td className="mono tabular">{stat.trigger_count}</td>
                      <td
                        className="mono tabular"
                        style={{ color: stat.false_positive_count > 0 ? 'var(--warn)' : undefined }}
                      >
                        {stat.false_positive_count}
                      </td>
                      <td
                        className="mono tabular"
                        style={{
                          color: fpRate > 30 ? 'var(--block)' : fpRate > 10 ? 'var(--warn)' : undefined,
                          fontWeight: fpRate > 20 ? 600 : 400,
                        }}
                      >
                        {fpRate.toFixed(1)}%
                      </td>
                      <td className="mono tabular" style={{ fontSize: '0.76rem' }}>
                        {stat.last_triggered_at ? formatTime(stat.last_triggered_at) : '—'}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        {confirmAction?.type === 'mute' && confirmAction.ruleId === stat.rule_id ? (
                          <div style={{ display: 'inline-flex', gap: '0.35rem' }}>
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              aria-label={`Confirm muting rule ${stat.rule_id} in active profile`}
                              onClick={() => handleMuteRule(stat.rule_id)}
                            >
                              Confirm Mute
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setConfirmAction(null)}
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => setConfirmAction({ type: 'mute', ruleId: stat.rule_id })}
                          >
                            Mute
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
