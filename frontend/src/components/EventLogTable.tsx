import React, { useState, useMemo } from 'react';
import { SecurityEvent, Verdict } from '../types';
import {
  ALL_CATEGORIES,
  compareEvents,
  EventSortField,
  formatCategory,
  formatPromptCategory,
  formatTime,
  isEventFlagged,
  matchesEventSearch,
  PROMPT_CATEGORIES,
  SortDir,
  verdictTagClass,
} from '../utils/format';
import { Search, ArrowUpDown, ArrowUp, ArrowDown } from 'lucide-react';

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
  const [promptCategoryFilter, setPromptCategoryFilter] = useState<string>('ALL');
  const [onlyFlagged, setOnlyFlagged] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [sortField, setSortField] = useState<EventSortField>('created_at');
  const [sortDir, setSortDir] = useState<SortDir>('desc');

  const toggleSort = (field: EventSortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const filteredEvents = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return events
      .filter(
        (ev) =>
          (verdictFilter === 'ALL' || ev.verdict === verdictFilter) &&
          (categoryFilter === 'ALL' || ev.primary_category === categoryFilter) &&
          (promptCategoryFilter === 'ALL' || (ev.prompt_category || 'input') === promptCategoryFilter) &&
          (!onlyFlagged || isEventFlagged(ev)) &&
          matchesEventSearch(ev, query),
      )
      .sort((a, b) => compareEvents(a, b, sortField, sortDir));
  }, [events, verdictFilter, categoryFilter, promptCategoryFilter, onlyFlagged, searchQuery, sortField, sortDir]);

  return (
    <section className="table-container" aria-label="Inspection event log">
      <div className="table-toolbar">
        <div className="toolbar-group">
          <div className="segmented" role="group" aria-label="Filter by verdict">
            {(['ALL', 'PASSED', 'BLOCKED', 'REDACTED'] as const).map((v) => (
              <button
                key={v}
                type="button"
                className={`seg-btn ${verdictFilter === v ? 'active' : ''}`}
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
            onChange={(e) => setCategoryFilter(e.target.value)}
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
              <SortableTh field="created_at" label="Time" width={96} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <SortableTh field="verdict" label="Verdict" width={96} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <SortableTh field="prompt_category" label="Type" width={92} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <th scope="col">Prompt</th>
              <SortableTh field="primary_category" label="Category" width={165} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <SortableTh field="risk_score" label="Risk" width={95} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
              <SortableTh field="review_status" label="Status" width={130} activeField={sortField} sortDir={sortDir} onToggle={toggleSort} />
            </tr>
          </thead>
          <tbody>
            {isLoading && events.length === 0 ? (
              <tr>
                <td colSpan={7} className="empty-cell">
                  Loading inspection events...
                </td>
              </tr>
            ) : filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={7} className="empty-cell">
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
                      <span className="tag tag-neutral">
                        {formatPromptCategory(ev.prompt_category)}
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
