import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { SecurityEvent, RuleStat, ReviewStatus, Verdict } from '../types';
import { api } from '../api/client';
import {
  ALL_CATEGORIES,
  compareEvents,
  EventSortField,
  exportEventsAsCsv,
  exportEventsAsJson,
  formatCategory,
  formatTime,
  isEventFlagged,
  isEventPendingReview,
  matchesEventSearch,
  SortDir,
  verdictTagClass,
} from '../utils/format';
import { ConfirmBar } from './ConfirmBar';
import { SortableTh } from './EventLogTable';
import {
  Search,
  SlidersHorizontal,
  ChevronLeft,
  ChevronRight,
  Download,
  X,
} from 'lucide-react';

const PAGE_SIZE = 10;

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
  selectedEventId?: string;
  activeProfileId?: string;
  onSelectEvent: (event: SecurityEvent) => void;
  onEventUpdated: (event: SecurityEvent) => void;
}

export const ReviewQueueView: React.FC<ReviewQueueViewProps> = ({
  events,
  selectedEventId,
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
  const [sortField, setSortField] = useState<EventSortField>('created_at');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [fetchedPendingEvents, setFetchedPendingEvents] = useState<SecurityEvent[]>([]);
  const [fetchedStatusEvents, setFetchedStatusEvents] = useState<SecurityEvent[]>([]);
  const [isLoadingQueue, setIsLoadingQueue] = useState<boolean>(false);
  const [ruleStats, setRuleStats] = useState<RuleStat[]>([]);
  const [isLoadingRules, setIsLoadingRules] = useState<boolean>(false);
  const [processingId, setProcessingId] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [confirmBulkFp, setConfirmBulkFp] = useState<boolean>(false);
  const [isBulkProcessing, setIsBulkProcessing] = useState<boolean>(false);
  const [focusedRowIndex, setFocusedRowIndex] = useState<number>(-1);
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
    return mergedEvents.filter((ev) =>
      statusFilter === 'pending' ? isEventPendingReview(ev) : ev.review_status === statusFilter,
    );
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

    return statusEvents
      .filter((ev) => {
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
        return matchesEventSearch(ev, q);
      })
      .sort((a, b) => compareEvents(a, b, sortField, sortDir));
  }, [statusEvents, verdictFilter, categoryFilter, severityFilter, ruleFilter, startDate, endDate, searchQuery, sortField, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filteredQueueEvents.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const queueEvents = useMemo(() => {
    const start = (currentPage - 1) * PAGE_SIZE;
    return filteredQueueEvents.slice(start, start + PAGE_SIZE);
  }, [filteredQueueEvents, currentPage]);

  useEffect(() => {
    setPage(1);
    setFocusedRowIndex(-1);
  }, [statusFilter, verdictFilter, categoryFilter, severityFilter, ruleFilter, startDate, endDate, searchQuery]);

  useEffect(() => {
    setSelectedIds([]);
    setConfirmBulkFp(false);
  }, [statusFilter]);

  useEffect(() => {
    setFocusedRowIndex((prev) =>
      queueEvents.length === 0 ? -1 : prev >= queueEvents.length ? queueEvents.length - 1 : prev
    );
  }, [queueEvents.length]);

  const toggleSort = (field: EventSortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const clearFacetFilters = () => {
    setVerdictFilter('ALL');
    setCategoryFilter('ALL');
    setSeverityFilter('ALL');
    setRuleFilter('ALL');
    setStartDate('');
    setEndDate('');
  };

  const showToast = useCallback((type: 'info' | 'error', text: string) => {
    setFeedback({ type, text });
    window.setTimeout(() => setFeedback(null), 4000);
  }, []);

  const handleQuickTriage = useCallback(
    async (event: SecurityEvent, status: 'false_positive' | 'confirmed_threat') => {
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
        setSelectedIds((prev) => prev.filter((id) => id !== event.id));
        showToast('info', `Event ${event.id.slice(0, 8)} marked as ${status.replace('_', ' ')}.`);
        fetchRuleStats();
      } catch (err) {
        showToast('error', `Failed to update event: ${String(err)}`);
      } finally {
        setProcessingId(null);
      }
    },
    [onEventUpdated, showToast],
  );

  const visiblePendingIds = useMemo(
    () => (statusFilter === 'pending' ? queueEvents.map((ev) => ev.id) : []),
    [queueEvents, statusFilter],
  );

  const allVisibleSelected =
    visiblePendingIds.length > 0 && visiblePendingIds.every((id) => selectedIds.includes(id));

  const toggleSelectAllVisible = () => {
    if (allVisibleSelected) {
      const visibleSet = new Set(visiblePendingIds);
      setSelectedIds((prev) => prev.filter((id) => !visibleSet.has(id)));
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...visiblePendingIds])));
    }
  };

  const toggleSelectId = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleBulkTriage = async (status: 'false_positive' | 'confirmed_threat') => {
    if (selectedIds.length === 0) return;
    setConfirmBulkFp(false);
    setIsBulkProcessing(true);
    const targetIds = [...selectedIds];
    let succeeded = 0;
    let failed = 0;

    try {
      const results = await Promise.allSettled(
        targetIds.map((id) =>
          api.reviewEvent(id, {
            review_status: status,
            notes: `Bulk triage via Review Queue: ${status}`,
            add_vector_anchor: status === 'false_positive',
          }),
        ),
      );
      const updatedEvents: SecurityEvent[] = [];
      for (const r of results) {
        if (r.status === 'fulfilled') {
          succeeded += 1;
          updatedEvents.push(r.value.event);
          onEventUpdated(r.value.event);
        } else {
          failed += 1;
        }
      }
      if (updatedEvents.length > 0) {
        const byId = new Map(updatedEvents.map((ev) => [ev.id, ev]));
        setFetchedPendingEvents((prev) => prev.map((item) => byId.get(item.id) ?? item));
        setFetchedStatusEvents((prev) => prev.map((item) => byId.get(item.id) ?? item));
      }
      setSelectedIds([]);
      fetchRuleStats();
      if (failed > 0) {
        showToast('error', `Updated ${succeeded} events; ${failed} failed.`);
      } else {
        showToast(
          'info',
          `Marked ${succeeded} ${succeeded === 1 ? 'event' : 'events'} as ${status.replace('_', ' ')}.`,
        );
      }
    } finally {
      setIsBulkProcessing(false);
    }
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable ||
          target.closest('dialog[open]'))
      ) {
        return;
      }
      if (document.querySelector('dialog[open]')) return;
      if (queueEvents.length === 0) return;

      if (e.key === 'j') {
        e.preventDefault();
        setFocusedRowIndex((prev) => Math.min(queueEvents.length - 1, prev + 1));
      } else if (e.key === 'k') {
        e.preventDefault();
        setFocusedRowIndex((prev) => (prev <= 0 ? 0 : prev - 1));
      } else if (e.key === 'Enter' && focusedRowIndex >= 0 && target?.tagName !== 'BUTTON') {
        const ev = queueEvents[focusedRowIndex];
        if (ev) {
          e.preventDefault();
          onSelectEvent(ev);
        }
      } else if (e.key === 'f' && statusFilter === 'pending' && focusedRowIndex >= 0) {
        const ev = queueEvents[focusedRowIndex];
        if (ev && processingId !== ev.id) {
          e.preventDefault();
          setConfirmAction({ type: 'fp', event: ev });
        }
      } else if (e.key === 'c' && statusFilter === 'pending' && focusedRowIndex >= 0) {
        const ev = queueEvents[focusedRowIndex];
        if (ev && processingId !== ev.id) {
          e.preventDefault();
          handleQuickTriage(ev, 'confirmed_threat');
        }
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [queueEvents, focusedRowIndex, statusFilter, processingId, onSelectEvent, handleQuickTriage]);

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
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setFeedback(null)}
            aria-label="Dismiss notification"
          >
            <X size={13} aria-hidden="true" />
          </button>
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
                aria-pressed={statusFilter === 'pending'}
                onClick={() => setStatusFilter('pending')}
              >
                Pending ({pendingCount})
              </button>
              <button
                type="button"
                className={`seg-btn ${statusFilter === 'false_positive' ? 'active' : ''}`}
                aria-pressed={statusFilter === 'false_positive'}
                onClick={() => setStatusFilter('false_positive')}
              >
                False Positives
              </button>
              <button
                type="button"
                className={`seg-btn ${statusFilter === 'confirmed_threat' ? 'active' : ''}`}
                aria-pressed={statusFilter === 'confirmed_threat'}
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
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={filteredQueueEvents.length === 0}
              onClick={() => exportEventsAsCsv(filteredQueueEvents, 'review-queue')}
              title="Export filtered queue as CSV"
              aria-label="Export filtered queue as CSV"
            >
              <Download size={12} aria-hidden="true" /> CSV
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={filteredQueueEvents.length === 0}
              onClick={() => exportEventsAsJson(filteredQueueEvents, 'review-queue')}
              title="Export filtered queue as JSON"
              aria-label="Export filtered queue as JSON"
            >
              JSON
            </button>
          </div>
        </div>

        {statusFilter === 'pending' && selectedIds.length > 0 && (
          <div className="table-toolbar-sub" style={{ justifyContent: 'space-between' }}>
            <span className="panel-meta tabular" style={{ color: 'var(--text-primary)', fontWeight: 500 }}>
              {selectedIds.length} selected
            </span>
            {confirmBulkFp ? (
              <ConfirmBar
                prompt={`Mark ${selectedIds.length} selected ${selectedIds.length === 1 ? 'event' : 'events'} as false positive and add benign anchors?`}
                confirmLabel="Confirm Bulk FP + Anchors"
                confirmVariant="pass"
                busy={isBulkProcessing}
                onConfirm={() => handleBulkTriage('false_positive')}
                onCancel={() => setConfirmBulkFp(false)}
              />
            ) : (
              <div className="toolbar-group">
                <button
                  type="button"
                  className="btn btn-pass btn-sm"
                  onClick={() => setConfirmBulkFp(true)}
                  disabled={isBulkProcessing}
                >
                  Bulk Mark FP
                </button>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={() => handleBulkTriage('confirmed_threat')}
                  disabled={isBulkProcessing}
                >
                  {isBulkProcessing ? 'Applying...' : 'Bulk Confirm Threat'}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setSelectedIds([])}
                  disabled={isBulkProcessing}
                >
                  Clear Selection
                </button>
              </div>
            )}
          </div>
        )}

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
                {statusFilter === 'pending' && (
                  <th scope="col" style={{ width: 38, textAlign: 'center' }}>
                    <input
                      type="checkbox"
                      checked={allVisibleSelected}
                      onChange={toggleSelectAllVisible}
                      aria-label="Select all visible pending items"
                      style={{ cursor: 'pointer' }}
                    />
                  </th>
                )}
                <SortableTh field="created_at" label="Time" width={96} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
                <SortableTh field="verdict" label="Verdict" width={92} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
                <SortableTh field="risk_score" label="Risk" width={82} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
                <SortableTh field="length" label="Chars" width={92} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
                <SortableTh field="primary_category" label="Category" width={155} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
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
                  <td colSpan={statusFilter === 'pending' ? 9 : 7} className="empty-cell">
                    Loading {statusFilter.replace('_', ' ')} items...
                  </td>
                </tr>
              ) : queueEvents.length === 0 ? (
                <tr>
                  <td colSpan={statusFilter === 'pending' ? 9 : 7} className="empty-cell">
                    No items in {statusFilter.replace('_', ' ')} queue.
                  </td>
                </tr>
              ) : (
                queueEvents.map((ev, rowIdx) => {
                  const isProcessing = processingId === ev.id;
                  const len = ev.raw_prompt?.length ?? 0;
                  const overSoft = isEventFlagged(ev) && len > 500;
                  const isSelected = selectedEventId === ev.id;
                  const isChecked = selectedIds.includes(ev.id);
                  const isKbFocused = focusedRowIndex === rowIdx;

                  return (
                    <tr
                      key={ev.id}
                      className={`clickable-row ${isSelected ? 'selected' : ''} ${isKbFocused ? 'kb-focused' : ''}`}
                      onClick={() => {
                        setFocusedRowIndex(rowIdx);
                        onSelectEvent(ev);
                      }}
                    >
                      {statusFilter === 'pending' && (
                        <td onClick={(e) => e.stopPropagation()} style={{ textAlign: 'center' }}>
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={() => toggleSelectId(ev.id)}
                            aria-label={`Select event ${ev.id.slice(0, 8)}`}
                            style={{ cursor: 'pointer' }}
                          />
                        </td>
                      )}
                      <td className="mono tabular" style={{ fontSize: '0.76rem', whiteSpace: 'nowrap' }} title={ev.created_at}>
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
                          aria-label={`Inspect event ${ev.id}`}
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
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            <span className="tabular">
              Page {currentPage} of {totalPages}
            </span>
            <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
              j/k move · Enter inspect{statusFilter === 'pending' ? ' · f mark FP · c confirm' : ''}
            </span>
          </div>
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

        <div className="table-scroll" role="region" aria-label="Noisy rules table" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col" style={{ width: 150 }}>Rule ID</th>
                <th scope="col" style={{ width: 170 }}>Category</th>
                <th scope="col" style={{ width: 100 }}>Triggers</th>
                <th scope="col" style={{ width: 120 }}>False Positives</th>
                <th scope="col" style={{ width: 100 }}>FP Rate</th>
                <th scope="col" style={{ width: 140 }}>Last Triggered</th>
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
                      <td className="mono tabular" style={{ fontSize: '0.76rem', whiteSpace: 'nowrap' }}>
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
