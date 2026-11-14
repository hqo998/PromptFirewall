import React, { useState, useMemo } from 'react';
import { SecurityEvent, ThreatCategory, Verdict } from '../types';
import { Search, Eye, ShieldCheck, ShieldAlert, AlertTriangle } from 'lucide-react';

interface EventLogTableProps {
  events: SecurityEvent[];
  onSelectEvent: (event: SecurityEvent) => void;
  isLoading?: boolean;
}

const ALL_CATEGORIES: ThreatCategory[] = [
  'instruction_override',
  'system_prompt_spoofing',
  'sql_injection',
  'xss',
  'log4shell',
  'command_injection',
  'obfuscation_evasion',
  'data_flood',
  'benign',
];

export const EventLogTable: React.FC<EventLogTableProps> = ({
  events,
  onSelectEvent,
  isLoading,
}) => {
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | Verdict>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [onlyFlagged, setOnlyFlagged] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      // Verdict filter
      if (verdictFilter !== 'ALL' && ev.verdict !== verdictFilter) {
        return false;
      }
      // Category filter
      if (categoryFilter !== 'ALL' && ev.primary_category !== categoryFilter) {
        return false;
      }
      // Flagged filter
      if (onlyFlagged && !ev.flagged_for_review && (ev.raw_prompt?.length ?? 0) <= 500) {
        return false;
      }
      // Search filter
      if (searchQuery.trim()) {
        const query = searchQuery.toLowerCase();
        const matchesPrompt = ev.raw_prompt ? ev.raw_prompt.toLowerCase().includes(query) : false;
        const matchesId = ev.id.toLowerCase().includes(query);
        const matchesCategory = ev.primary_category.toLowerCase().includes(query);
        const matchesRule = ev.matched_signals ? ev.matched_signals.some(
          (s) => s.rule_id.toLowerCase().includes(query) || s.description.toLowerCase().includes(query)
        ) : false;
        if (!matchesPrompt && !matchesId && !matchesCategory && !matchesRule) {
          return false;
        }
      }
      return true;
    });
  }, [events, verdictFilter, categoryFilter, onlyFlagged, searchQuery]);

  // Format time nicely
  const formatTime = (isoString: string) => {
    try {
      const date = new Date(isoString);
      return date.toLocaleTimeString(undefined, {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return isoString;
    }
  };

  return (
    <div className="table-container">
      {/* Toolbar */}
      <div className="table-toolbar">
        <div className="toolbar-group">
          {/* Verdict Tabs */}
          <button
            className={`filter-btn ${verdictFilter === 'ALL' ? 'active' : ''}`}
            onClick={() => setVerdictFilter('ALL')}
          >
            All Verdicts
          </button>
          <button
            className={`filter-btn ${verdictFilter === 'PASSED' ? 'active' : ''}`}
            onClick={() => setVerdictFilter('PASSED')}
          >
            Passed
          </button>
          <button
            className={`filter-btn ${verdictFilter === 'BLOCKED' ? 'active' : ''}`}
            onClick={() => setVerdictFilter('BLOCKED')}
          >
            Blocked
          </button>

          {/* Category Dropdown */}
          <select
            className="select-custom"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
          >
            <option value="ALL">All Categories</option>
            {ALL_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {cat.replace(/_/g, ' ')}
              </option>
            ))}
          </select>

          {/* Flagged >500 Toggle */}
          <button
            className={`filter-btn ${onlyFlagged ? 'active-flagged' : ''}`}
            onClick={() => setOnlyFlagged(!onlyFlagged)}
          >
            <AlertTriangle size={13} style={{ display: 'inline', marginRight: 4 }} />
            &gt;500 Chars / Flagged
          </button>
        </div>

        {/* Search Input */}
        <div className="toolbar-group">
          <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
            <Search size={14} style={{ position: 'absolute', left: 10, color: 'var(--text-dim)' }} />
            <input
              type="text"
              placeholder="Search prompt, rule ID, event..."
              className="input-search"
              style={{ paddingLeft: '2rem' }}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <span style={{ fontSize: '0.75rem', color: 'var(--text-dim)' }}>
            Showing {filteredEvents.length} of {events.length}
          </span>
        </div>
      </div>

      {/* Table */}
      <div style={{ overflowX: 'auto' }}>
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: 100 }}>Time</th>
              <th style={{ width: 110 }}>Verdict</th>
              <th style={{ width: 130 }}>Risk / Conf</th>
              <th style={{ width: 150 }}>Category</th>
              <th>Prompt Preview</th>
              <th style={{ width: 120 }}>Signals</th>
              <th style={{ width: 75 }}>Latency</th>
              <th style={{ width: 110 }}>Review</th>
              <th style={{ width: 85, textAlign: 'center' }}>Action</th>
            </tr>
          </thead>
          <tbody>
            {isLoading && events.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                  Loading real-time events...
                </td>
              </tr>
            ) : filteredEvents.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-dim)' }}>
                  No events match the selected filters.
                </td>
              </tr>
            ) : (
              filteredEvents.map((ev) => {
                const isPassed = ev.verdict === 'PASSED';
                const isLengthFlagged = Boolean(ev.flagged_for_review) || (ev.raw_prompt?.length ?? 0) > 500;
                const topVector = ev.vector_matches?.[0];

                return (
                  <tr key={ev.id}>
                    {/* Time */}
                    <td className="mono" style={{ fontSize: '0.78rem' }}>
                      {formatTime(ev.created_at)}
                    </td>

                    {/* Verdict */}
                    <td>
                      <span className={`badge ${isPassed ? 'badge-passed' : 'badge-blocked'}`}>
                        {isPassed ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />}
                        {ev.verdict}
                      </span>
                    </td>

                    {/* Risk & Confidence */}
                    <td>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem' }}>
                          <span className="mono" style={{ color: isPassed ? 'var(--text-muted)' : 'var(--accent-rose)' }}>
                            {(ev.risk_score ?? 0).toFixed(2)}
                          </span>
                          <span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>
                            {Math.round((ev.confidence ?? 0) * 100)}%
                          </span>
                        </div>
                        <div className="progress-track" style={{ height: 4 }}>
                          <div
                            className={`progress-fill ${isPassed ? 'fill-emerald' : 'fill-rose'}`}
                            style={{ width: `${Math.round((ev.risk_score ?? 0) * 100)}%` }}
                          />
                        </div>
                      </div>
                    </td>

                    {/* Category */}
                    <td>
                      <span className="badge badge-category">
                        {ev.primary_category.replace(/_/g, ' ')}
                      </span>
                    </td>

                    {/* Prompt Preview & Badges */}
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className="prompt-cell" title={ev.raw_prompt}>
                          {ev.raw_prompt}
                        </span>
                        {isLengthFlagged && (
                          <span className="badge badge-flagged" title={`${ev.raw_prompt?.length ?? 0} chars (Soft Limit Triggered)`}>
                            &gt;500
                          </span>
                        )}
                        {(() => {
                          const obfFlags = ev.normalization?.obfuscation_flags || ev.normalization_flags || [];
                          return obfFlags.length > 0 ? (
                            <span className="badge badge-purple" title={obfFlags.join(', ')}>
                              {obfFlags[0]}
                            </span>
                          ) : null;
                        })()}
                      </div>
                    </td>

                    {/* Signals */}
                    <td style={{ fontSize: '0.75rem' }}>
                      <div className="mono">
                        {ev.matched_signals?.length > 0 && (
                          <span style={{ color: 'var(--accent-rose)' }}>
                            {ev.matched_signals.length} rule{ev.matched_signals.length > 1 ? 's' : ''}
                          </span>
                        )}
                        {ev.matched_signals?.length > 0 && topVector && ' • '}
                        {topVector && (
                          <span style={{ color: topVector.polarity === 'malicious' ? 'var(--accent-amber)' : 'var(--accent-emerald)' }}>
                            v:{(topVector.similarity ?? 0).toFixed(2)}
                          </span>
                        )}
                        {(!ev.matched_signals || ev.matched_signals.length === 0) && !topVector && (
                          <span style={{ color: 'var(--text-dim)' }}>None</span>
                        )}
                      </div>
                    </td>

                    {/* Latency */}
                    <td className="mono" style={{ fontSize: '0.75rem' }}>
                      {ev.latency_ms?.toFixed(1) ?? 0}ms
                    </td>

                    {/* Review Status */}
                    <td>
                      {ev.review_status === 'false_positive' ? (
                        <span className="badge badge-passed" style={{ fontSize: '0.68rem' }}>FP Refined</span>
                      ) : ev.review_status === 'confirmed_threat' ? (
                        <span className="badge badge-blocked" style={{ fontSize: '0.68rem' }}>Threat</span>
                      ) : (Boolean(ev.flagged_for_review) || (ev.raw_prompt?.length ?? 0) > 500) && (ev.review_status === 'pending' || ev.review_status === 'unreviewed') ? (
                        <span className="badge badge-flagged" style={{ fontSize: '0.68rem' }}>Pending</span>
                      ) : (
                        <span style={{ color: 'var(--text-dim)', fontSize: '0.75rem' }}>—</span>
                      )}
                    </td>

                    {/* Action */}
                    <td style={{ textAlign: 'center' }}>
                      <button
                        className="btn btn-secondary btn-xs"
                        onClick={() => onSelectEvent(ev)}
                        title="Deep-dive inspect event"
                      >
                        <Eye size={12} />
                        Inspect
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
  );
};
