import React, { useState, useMemo, useEffect, useRef } from 'react';
import { SecurityEvent, Verdict } from '../types';
import {
  ALL_CATEGORIES,
  compareEvents,
  EventSortField,
  exportEventsAsCsv,
  exportEventsAsJson,
  formatCategory,
  formatPromptCategory,
  formatTime,
  isEventFlagged,
  matchesEventSearch,
  matchesMinuteBucket,
  PROMPT_CATEGORIES,
  SortDir,
  verdictTagClass,
} from '../utils/format';
import { Search, ArrowUpDown, ArrowUp, ArrowDown, Download, X } from 'lucide-react';

interface SortHeaderProps {
  field: EventSortField;
  label: string;
  activeField: EventSortField;
  sortDir: SortDir;
  onToggle: (field: EventSortField) => void;
  width?: number;
}

export const SortableTh: React.FC<SortHeaderProps> = ({
  field,
  label,
  activeField,
  sortDir,
  onToggle,
  width,
}) => {
  const isActive = activeField === field;
  const ariaSort = isActive ? (sortDir === 'asc' ? 'ascending' : 'descending') : undefined;
  return (
    <th scope="col" aria-sort={ariaSort} style={width ? { width } : undefined}>
      <button type="button" className="th-sort-btn" onClick={() => onToggle(field)}>
        {label}{' '}
        {!isActive ? (
          <ArrowUpDown size={11} aria-hidden="true" style={{ opacity: 0.4 }} />
        ) : sortDir === 'asc' ? (
          <ArrowUp size={11} aria-hidden="true" />
        ) : (
          <ArrowDown size={11} aria-hidden="true" />
        )}
      </button>
    </th>
  );
};

interface EventLogTableProps {
  events: SecurityEvent[];
  selectedEventId?: string;
  externalCategoryFilter?: string;
  onExternalCategoryChange?: (category: string) => void;
  externalTimeBucket?: string | null;
  onClearExternalTimeBucket?: () => void;
  onSelectEvent: (event: SecurityEvent) => void;
  isLoading?: boolean;
}

export const EventLogTable: React.FC<EventLogTableProps> = ({
  events,
  selectedEventId,
  externalCategoryFilter,
  onExternalCategoryChange,
  externalTimeBucket,
  onClearExternalTimeBucket,
  onSelectEvent,
  isLoading,
}) => {
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | Verdict>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>(externalCategoryFilter ?? 'ALL');
  const [promptCategoryFilter, setPromptCategoryFilter] = useState<string>('ALL');
  const [onlyFlagged, setOnlyFlagged] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [sortField, setSortField] = useState<EventSortField>('created_at');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [focusedRowIndex, setFocusedRowIndex] = useState<number>(-1);
  const sectionRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (externalCategoryFilter !== undefined) {
      setCategoryFilter(externalCategoryFilter);
    }
  }, [externalCategoryFilter]);

  const handleCategoryChange = (value: string) => {
    setCategoryFilter(value);
    onExternalCategoryChange?.(value);
  };

  const toggleSort = (field: EventSortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const hasActiveFilters =
    verdictFilter !== 'ALL' ||
    categoryFilter !== 'ALL' ||
    promptCategoryFilter !== 'ALL' ||
    onlyFlagged ||
    Boolean(externalTimeBucket) ||
    searchQuery.trim().length > 0;

  const resetFilters = () => {
    setVerdictFilter('ALL');
    setCategoryFilter('ALL');
    onExternalCategoryChange?.('ALL');
    onClearExternalTimeBucket?.();
    setPromptCategoryFilter('ALL');
    setOnlyFlagged(false);
    setSearchQuery('');
  };

  const filteredEvents = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return events
      .filter(
        (ev) =>
          (verdictFilter === 'ALL' || ev.verdict === verdictFilter) &&
          (categoryFilter === 'ALL' || ev.primary_category === categoryFilter) &&
          (promptCategoryFilter === 'ALL' || (ev.prompt_category || 'input').toLowerCase() === promptCategoryFilter) &&
          (!onlyFlagged || isEventFlagged(ev)) &&
          matchesMinuteBucket(ev.created_at, externalTimeBucket) &&
          matchesEventSearch(ev, query),
      )
      .sort((a, b) => compareEvents(a, b, sortField, sortDir));
  }, [events, verdictFilter, categoryFilter, promptCategoryFilter, onlyFlagged, externalTimeBucket, searchQuery, sortField, sortDir]);

  useEffect(() => {
    setFocusedRowIndex((prev) =>
      filteredEvents.length === 0 ? -1 : prev >= filteredEvents.length ? filteredEvents.length - 1 : prev
    );
  }, [filteredEvents.length]);

  const handleTableKeyDown = (e: React.KeyboardEvent<HTMLElement>) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const target = e.target as HTMLElement | null;
    if (
      target &&
      (target.tagName === 'INPUT' ||
        target.tagName === 'TEXTAREA' ||
        target.tagName === 'SELECT' ||
        target.isContentEditable)
    ) {
      return;
    }
    if (filteredEvents.length === 0) return;

    if (e.key === 'j') {
      e.preventDefault();
      setFocusedRowIndex((prev) => Math.min(filteredEvents.length - 1, prev + 1));
    } else if (e.key === 'k') {
      e.preventDefault();
      setFocusedRowIndex((prev) => (prev <= 0 ? 0 : prev - 1));
    } else if (e.key === 'Enter' && focusedRowIndex >= 0 && target?.tagName !== 'BUTTON') {
      const ev = filteredEvents[focusedRowIndex];
      if (ev) {
        e.preventDefault();
        onSelectEvent(ev);
      }
    }
  };

  return (
    <section
      ref={sectionRef}
      className="table-container"
      aria-label="Inspection event log"
      onKeyDown={handleTableKeyDown}
    >
      <div className="table-toolbar">
        <div className="toolbar-group">
          <div className="segmented" role="group" aria-label="Filter by verdict">
            {(['ALL', 'PASSED', 'BLOCKED', 'REDACTED'] as const).map((v) => (
              <button
                key={v}
                type="button"
                className={`seg-btn ${verdictFilter === v ? 'active' : ''}`}
                aria-pressed={verdictFilter === v}
                onClick={() => setVerdictFilter(v)}
              >
                {v === 'ALL' ? 'All' : v[0] + v.slice(1).toLowerCase()}
              </button>
            ))}
          </div>

          <select
            className="select-control"
            aria-label="Filter by threat category"
            value={categoryFilter}
            onChange={(e) => handleCategoryChange(e.target.value)}
          >
            <option value="ALL">All threat categories</option>
            {ALL_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {formatCategory(cat)}
              </option>
            ))}
          </select>

          <select
            className="select-control"
            aria-label="Filter by prompt category"
            value={promptCategoryFilter}
            onChange={(e) => setPromptCategoryFilter(e.target.value)}
          >
            <option value="ALL">All prompt types</option>
            {PROMPT_CATEGORIES.map((pcat) => (
              <option key={pcat} value={pcat}>
                {formatPromptCategory(pcat)}
              </option>
            ))}
          </select>

          <button
            type="button"
            className={`filter-toggle ${onlyFlagged ? 'active-warn' : ''}`}
            onClick={() => setOnlyFlagged((v) => !v)}
            aria-pressed={onlyFlagged}
          >
            Flagged only
          </button>

          {externalTimeBucket && onClearExternalTimeBucket && (
            <button
              type="button"
              className="filter-toggle active"
              onClick={onClearExternalTimeBucket}
              title="Clear timeline bucket filter"
            >
              Window {formatTime(externalTimeBucket).slice(0, 5)} <X size={12} aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="toolbar-group">
          <div className="search-wrap">
            <Search size={13} className="search-icon" aria-hidden="true" />
            <input
              type="search"
              placeholder="Search prompt, rule, ID..."
              aria-label="Search inspection events"
              className="input-control input-search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <span className="panel-meta tabular">
            {filteredEvents.length === events.length
              ? `${events.length} events`
              : `${filteredEvents.length} of ${events.length}`}
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={filteredEvents.length === 0}
            onClick={() => exportEventsAsCsv(filteredEvents, 'inspection-events')}
            title="Export filtered events as CSV"
            aria-label="Export filtered events as CSV"
          >
            <Download size={12} aria-hidden="true" /> CSV
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={filteredEvents.length === 0}
            onClick={() => exportEventsAsJson(filteredEvents, 'inspection-events')}
            title="Export filtered events as JSON"
            aria-label="Export filtered events as JSON"
          >
            JSON
          </button>
        </div>
      </div>

      <div className="table-scroll" role="region" aria-label="Events table" tabIndex={0}>
        <table className="data-table">
          <thead>
            <tr>
              <SortableTh field="created_at" label="Time" width={96} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <SortableTh field="verdict" label="Verdict" width={96} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <th scope="col">Prompt</th>
              <SortableTh field="primary_category" label="Category" width={165} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <SortableTh field="risk_score" label="Risk" width={95} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <SortableTh field="review_status" label="Status" width={130} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
            </tr>
          </thead>
          <tbody>
            {isLoading && events.length === 0 ? (
              <tr>
                <td colSpan={6} className="empty-cell">
                  Loading inspection events...
                </td>
              </tr>
            ) : filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={6} className="empty-cell">
                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap', justifyContent: 'center' }}>
                    <span>
                      {events.length === 0
                        ? 'No inspection events recorded yet.'
                        : 'No events match the active filters.'}
                    </span>
                    {hasActiveFilters && events.length > 0 && (
                      <button type="button" className="btn btn-secondary btn-sm" onClick={resetFilters}>
                        Reset filters
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ) : (
              filteredEvents.map((ev, rowIdx) => {
                const flagged = isEventFlagged(ev);
                const pendingReview =
                  flagged && (ev.review_status === 'pending' || ev.review_status === 'unreviewed');
                const ruleCount = ev.matched_signals?.length ?? 0;
                const promptType = (ev.prompt_category || 'input').toLowerCase();
                const promptTypeLabel = formatPromptCategory(promptType);
                const showPromptType = promptType !== 'input';
                const isSelected = selectedEventId === ev.id;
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
                    <td className="mono tabular" style={{ fontSize: '0.76rem', whiteSpace: 'nowrap' }} title={ev.created_at}>
                      {formatTime(ev.created_at)}
                    </td>

                    <td>
                      <span className={`tag ${verdictTagClass(ev.verdict)}`}>
                        {ev.verdict}
                      </span>
                    </td>

                    <td>
                      <button
                        type="button"
                        className="row-open-btn"
                        aria-label={`Inspect ${promptTypeLabel.toLowerCase()} event ${ev.id}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectEvent(ev);
                        }}
                      >
                        <span className="prompt-cell event-prompt-cell">{ev.raw_prompt}</span>
                        {showPromptType && (
                          <span className="tag tag-subtle" title={`Prompt type: ${promptTypeLabel}`}>
                            {promptTypeLabel}
                          </span>
                        )}
                        {ruleCount > 0 && (
                          <span className="tag tag-neutral mono tabular prompt-meta-tag">
                            {ruleCount} {ruleCount === 1 ? 'rule' : 'rules'}
                          </span>
                        )}
                      </button>
                    </td>

                    <td>{formatCategory(ev.primary_category)}</td>

                    <td
                      className="mono tabular"
                      style={{
                        color:
                          ev.verdict === 'PASSED'
                            ? 'var(--text-secondary)'
                            : ev.verdict === 'REDACTED'
                            ? 'var(--warn)'
                            : 'var(--block)',
                      }}
                    >
                      {(ev.risk_score ?? 0).toFixed(2)}
                    </td>

                    <td>
                      {ev.review_status === 'false_positive' ? (
                        <span className="tag tag-pass">False positive</span>
                      ) : ev.review_status === 'confirmed_threat' ? (
                        <span className="tag tag-block">Confirmed</span>
                      ) : pendingReview ? (
                        <span className="tag tag-warn">Needs review</span>
                      ) : (
                        <span className="mono tabular" style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                          {ev.latency_ms?.toFixed(1) ?? '0.0'} ms
                        </span>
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
  );
};
