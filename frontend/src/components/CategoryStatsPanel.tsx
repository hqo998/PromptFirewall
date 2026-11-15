import React from 'react';
import { MetricsSummary } from '../types';
import { ATTACK_CATEGORIES, CATEGORY_LABELS } from '../utils/format';

interface CategoryStatsPanelProps {
  metrics: MetricsSummary | null;
}

export const CategoryStatsPanel: React.FC<CategoryStatsPanelProps> = ({ metrics }) => {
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
          {idleCount > 0 && activeCategories.length > 0 && (
            <span className="panel-meta">{idleCount} categories with 0 hits</span>
          )}
        </div>

        {activeCategories.length === 0 ? (
          <div className="panel-meta" style={{ padding: '2.5rem 0', textAlign: 'center' }}>
            No threat detections recorded across the 8 monitored categories.
          </div>
        ) : (
          <div className="category-list">
            {activeCategories.map(({ cat, count, blocked }) => {
              const widthPct = maxCategoryCount > 0 ? (count / maxCategoryCount) * 100 : 0;
              return (
                <div key={cat} className="category-row">
                  <div className="category-row-head">
                    <span className="category-row-name">{CATEGORY_LABELS[cat]}</span>
                    <span className="category-row-counts">
                      {count.toLocaleString()} hits · {blocked.toLocaleString()} blocked
                    </span>
                  </div>
                  <div className="meter-track" title={`${count} hits (${blocked} blocked)`}>
                    <div
                      className="meter-fill block"
                      style={{ width: `${Math.max(3, widthPct)}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="surface surface-padded timeline-panel">
        <div className="panel-header">
          <h2 className="panel-title">Traffic Timeline</h2>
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

                return (
                  <div
                    key={index}
                    className="timeline-col"
                    title={`${formatBucketLabel(point.timestamp)}: ${point.passed} passed, ${point.blocked} blocked (${total} total)`}
                  >
                    <div className="timeline-bar-blocked" style={{ height: `${blockedHeight}%` }} />
                    <div className="timeline-bar-passed" style={{ height: `${passedHeight}%` }} />
                  </div>
                );
              })}
            </div>
            <div className="timeline-labels">
              <span>{formatBucketLabel(timeline[0]?.timestamp)}</span>
              <span>{formatBucketLabel(timeline[timeline.length - 1]?.timestamp)}</span>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
