import React from 'react';
import { MetricsSummary, ThreatCategory } from '../types';
import { ATTACK_CATEGORIES, CATEGORY_LABELS } from '../utils/format';

interface CategoryStatsPanelProps {
  metrics: MetricsSummary | null;
  selectedCategory?: string;
  onSelectCategory?: (category: string) => void;
  selectedTimeBucket?: string | null;
  onSelectTimeBucket?: (bucket: string | null) => void;
}

export const CategoryStatsPanel: React.FC<CategoryStatsPanelProps> = ({
  metrics,
  selectedCategory = 'ALL',
  onSelectCategory,
  selectedTimeBucket = null,
  onSelectTimeBucket,
}) => {
  const stats = metrics?.category_stats ?? ({} as MetricsSummary['category_stats']);
  const timeline = metrics?.timeline ?? [];

  const activeCategories = ATTACK_CATEGORIES
    .map((cat) => ({
      cat,
      ...(stats[cat] || { count: 0, blocked: 0, block_rate: 0 }),
    }))
    .filter((item) => item.count > 0)
    .sort((a, b) => b.count - a.count);

  const maxCategoryCount = activeCategories[0]?.count ?? 1;
  const idleCount = ATTACK_CATEGORIES.length - activeCategories.length;

  const formatBucketLabel = (ts?: string) => {
    if (!ts) return '—';
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return ts;
    return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  };

  const maxTimelineCount = Math.max(
    1,
    ...timeline.map((point) => point.passed + point.blocked)
  );

  return (
    <section className="stats-grid" aria-label="Threat distribution and traffic timeline">
      <div className="surface surface-padded">
        <div className="panel-header">
          <h2 className="panel-title">Threat Categories</h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            {selectedCategory !== 'ALL' && onSelectCategory && (
              <button
                type="button"
                className="tag tag-accent"
                style={{ border: '1px solid var(--accent-border)', cursor: 'pointer' }}
                onClick={() => onSelectCategory('ALL')}
                title="Clear category filter"
              >
                {CATEGORY_LABELS[selectedCategory as ThreatCategory] ?? selectedCategory} ×
              </button>
            )}
            {idleCount > 0 && activeCategories.length > 0 && (
              <span className="panel-meta tabular">{idleCount} categories with 0 hits</span>
            )}
          </div>
        </div>

        {activeCategories.length === 0 ? (
          <div className="panel-meta" style={{ padding: '2.5rem 0', textAlign: 'center' }}>
            No threat detections recorded across the {ATTACK_CATEGORIES.length} monitored categories.
          </div>
        ) : (
          <div className="category-list">
            {activeCategories.map(({ cat, count, blocked }) => {
              const widthPct = maxCategoryCount > 0 ? (count / maxCategoryCount) * 100 : 0;
              const isSelected = selectedCategory === cat;
              return (
                <button
                  key={cat}
                  type="button"
                  className={`category-row category-row-btn ${isSelected ? 'active' : ''}`}
                  aria-pressed={isSelected}
                  onClick={() => onSelectCategory?.(isSelected ? 'ALL' : cat)}
                  title={`Click to ${isSelected ? 'clear' : 'filter'} ${CATEGORY_LABELS[cat]} events`}
                >
                  <div className="category-row-head">
                    <span className="category-row-name">{CATEGORY_LABELS[cat]}</span>
                    <span className="category-row-counts">
                      {count.toLocaleString()} hits · {blocked.toLocaleString()} blocked
                    </span>
                  </div>
                  <div className="meter-track">
                    <div
                      className="meter-fill block"
                      style={{ width: `${Math.max(3, widthPct)}%` }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      <div className="surface surface-padded timeline-panel">
        <div className="panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <h2 className="panel-title">Traffic Timeline</h2>
            {selectedTimeBucket && onSelectTimeBucket && (
              <button
                type="button"
                className="tag tag-accent"
                style={{ border: '1px solid var(--accent-border)', cursor: 'pointer' }}
                onClick={() => onSelectTimeBucket(null)}
                title="Clear time bucket filter"
              >
                {formatBucketLabel(selectedTimeBucket)} ×
              </button>
            )}
          </div>
          <div className="timeline-legend">
            <span className="legend-item">
              <span className="legend-swatch" style={{ backgroundColor: 'var(--pass)' }} />
              Passed
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ backgroundColor: 'var(--block)' }} />
              Blocked
            </span>
          </div>
        </div>

        {timeline.length === 0 ? (
          <div className="panel-meta" style={{ padding: '2.5rem 0', textAlign: 'center' }}>
            Awaiting traffic buckets...
          </div>
        ) : (
          <div className="timeline-body">
            <div className="timeline-container">
              {timeline.map((point, index) => {
                const total = point.passed + point.blocked;
                const passedHeight = (point.passed / maxTimelineCount) * 100;
                const blockedHeight = (point.blocked / maxTimelineCount) * 100;
                const isSelected = selectedTimeBucket === point.timestamp;

                return (
                  <button
                    key={point.timestamp || index}
                    type="button"
                    className={`timeline-col ${isSelected ? 'active' : ''}`}
                    aria-pressed={isSelected}
                    aria-label={`Filter events at ${formatBucketLabel(point.timestamp)}: ${point.passed} passed, ${point.blocked} blocked`}
                    title={`${formatBucketLabel(point.timestamp)}: ${point.passed} passed, ${point.blocked} blocked (${total} total) — click to filter`}
                    onClick={() => onSelectTimeBucket?.(isSelected ? null : point.timestamp)}
                  >
                    <div className="timeline-bar-blocked" style={{ height: `${blockedHeight}%` }} />
                    <div className="timeline-bar-passed" style={{ height: `${passedHeight}%` }} />
                  </button>
                );
              })}
            </div>
            <div className="timeline-labels tabular">
              <span>{formatBucketLabel(timeline[0]?.timestamp)}</span>
              <span>{formatBucketLabel(timeline[timeline.length - 1]?.timestamp)}</span>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
