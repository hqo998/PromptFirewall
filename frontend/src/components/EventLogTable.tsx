import React, { useState, useMemo } from 'react';
import { SecurityEvent, Verdict } from '../types';
import { ALL_CATEGORIES, formatCategory, formatTime, isEventFlagged, verdictTagClass } from '../utils/format';
import { Search, ArrowUpDown, ArrowUp, ArrowDown } from 'lucide-react';

type SortField = 'created_at' | 'verdict' | 'risk_score' | 'primary_category' | 'review_status';
type SortDir = 'asc' | 'desc';

interface EventLogTableProps {
  events: SecurityEvent[];
  onSelectEvent: (event: SecurityEvent) => void;
  isLoading?: boolean;
}

export const EventLogTable: React.FC<EventLogTableProps> = ({
  events,
  onSelectEvent,
  isLoading,
}) => {
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | Verdict>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [onlyFlagged, setOnlyFlagged] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [sortField, setSortField] = useState<SortField>('created_at');
  const [sortDir, setSortDir] = useState<SortDir>('desc');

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

  const filteredEvents = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();

    const filtered = events.filter((ev) => {
      if (verdictFilter !== 'ALL' && ev.verdict !== verdictFilter) return false;
      if (categoryFilter !== 'ALL' && ev.primary_category !== categoryFilter) return false;
      if (onlyFlagged && !isEventFlagged(ev)) return false;

      if (query) {
        const matchesPrompt = ev.raw_prompt?.toLowerCase().includes(query);
        const matchesId = ev.id.toLowerCase().includes(query);
        const matchesCategory = ev.primary_category.toLowerCase().includes(query);
        const matchesRule = ev.matched_signals?.some(
          (s) => s.rule_id.toLowerCase().includes(query) || s.description.toLowerCase().includes(query)
        );
        if (!matchesPrompt && !matchesId && !matchesCategory && !matchesRule) return false;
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
        case 'primary_category':
          return a.primary_category.localeCompare(b.primary_category) * dir;
        case 'review_status':
          return a.review_status.localeCompare(b.review_status) * dir;
        case 'created_at':
        default:
          return a.created_at.localeCompare(b.created_at) * dir;
      }
    });
  }, [events, verdictFilter, categoryFilter, onlyFlagged, searchQuery, sortField, sortDir]);

  return (
    <section className="table-container" aria-label="Inspection event log">
      <div className="table-toolbar">
        <div className="toolbar-group">
          <div className="segmented" role="group" aria-label="Filter by verdict">
            <button
              type="button"
              className={`seg-btn ${verdictFilter === 'ALL' ? 'active' : ''}`}
              onClick={() => setVerdictFilter('ALL')}
            >
              All
            </button>
            <button
              type="button"
              className={`seg-btn ${verdictFilter === 'PASSED' ? 'active' : ''}`}
              onClick={() => setVerdictFilter('PASSED')}
            >
              Passed
            </button>
            <button
              type="button"
              className={`seg-btn ${verdictFilter === 'BLOCKED' ? 'active' : ''}`}
              onClick={() => setVerdictFilter('BLOCKED')}
            >
              Blocked
            </button>
            <button
              type="button"
              className={`seg-btn ${verdictFilter === 'REDACTED' ? 'active' : ''}`}
              onClick={() => setVerdictFilter('REDACTED')}
            >
              Redacted
            </button>
          </div>

          <select
            className="select-control"
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
          >
            <option value="ALL">All categories</option>
            {ALL_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {formatCategory(cat)}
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
        </div>
      </div>

      <div className="table-scroll" role="region" aria-label="Events table" tabIndex={0}>
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col" aria-sort={getAriaSort('created_at')} style={{ width: 96 }}>
                <button type="button" className="th-sort-btn" onClick={() => toggleSort('created_at')}>
                  Time {renderSortIcon('created_at')}
                </button>
              </th>
              <th scope="col" aria-sort={getAriaSort('verdict')} style={{ width: 96 }}>
                <button type="button" className="th-sort-btn" onClick={() => toggleSort('verdict')}>
                  Verdict {renderSortIcon('verdict')}
                </button>
              </th>
              <th scope="col">Prompt</th>
              <th scope="col" aria-sort={getAriaSort('primary_category')} style={{ width: 165 }}>
                <button type="button" className="th-sort-btn" onClick={() => toggleSort('primary_category')}>
                  Category {renderSortIcon('primary_category')}
                </button>
              </th>
              <th scope="col" aria-sort={getAriaSort('risk_score')} style={{ width: 95 }}>
                <button type="button" className="th-sort-btn" onClick={() => toggleSort('risk_score')}>
                  Risk {renderSortIcon('risk_score')}
                </button>
              </th>
              <th scope="col" aria-sort={getAriaSort('review_status')} style={{ width: 130 }}>
                <button type="button" className="th-sort-btn" onClick={() => toggleSort('review_status')}>
                  Status {renderSortIcon('review_status')}
                </button>
              </th>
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
                  No events match the active filters.
                </td>
              </tr>
            ) : (
              filteredEvents.map((ev) => {
                const flagged = isEventFlagged(ev);
                const pendingReview =
                  flagged && (ev.review_status === 'pending' || ev.review_status === 'unreviewed');
                const ruleCount = ev.matched_signals?.length ?? 0;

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
                        <span className="prompt-cell">{ev.raw_prompt}</span>
                        {ruleCount > 0 && (
                          <span className="tag tag-neutral mono" style={{ fontSize: '0.7rem' }}>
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
