import React from 'react';
import { MetricsSummary } from '../types';
import { ArrowRight } from 'lucide-react';

interface MetricsCardsProps {
  metrics: MetricsSummary | null;
  onNavigateToReview?: () => void;
}

export const MetricsCards: React.FC<MetricsCardsProps> = ({ metrics, onNavigateToReview }) => {
  const total = metrics?.total_inspections ?? 0;
  const passed = metrics?.passed_count ?? 0;
  const redacted = metrics?.redacted_count ?? 0;
  const blocked = metrics?.blocked_count ?? 0;
  const blockRate = metrics?.block_rate_pct ?? (total > 0 ? (blocked / total) * 100 : 0);
  const reviewCount = metrics?.review_queue_count ?? 0;
  const avgLatency = metrics?.avg_latency_ms ?? 0;
  const p95Latency = metrics?.p95_latency_ms ?? 0;

  const blockRateColor =
    blockRate > 25 ? 'var(--block)' : blockRate > 10 ? 'var(--warn)' : 'var(--text-primary)';

  const latencyColor =
    avgLatency > 50 || p95Latency > 150
      ? 'var(--block)'
      : avgLatency > 20 || p95Latency > 60
      ? 'var(--warn)'
      : 'var(--text-primary)';

  return (
    <section className="kpi-strip" aria-label="Firewall overview metrics">
      <div className="kpi-cell">
        <span className="kpi-label">Inspections</span>
        <div className="kpi-value">{total.toLocaleString()}</div>
        <div className="kpi-sub">
          <span style={{ color: 'var(--pass)' }}>{passed.toLocaleString()} passed</span>
          {redacted > 0 && (
            <>
              <span>·</span>
              <span style={{ color: 'var(--warn)' }}>{redacted.toLocaleString()} redacted</span>
            </>
          )}
          <span>·</span>
          <span style={{ color: blocked > 0 ? 'var(--block)' : 'var(--text-muted)' }}>
            {blocked.toLocaleString()} blocked
          </span>
        </div>
      </div>

      <div className="kpi-cell">
        <span className="kpi-label">Block Rate</span>
        <div className="kpi-value" style={{ color: blockRateColor }}>
          {blockRate.toFixed(1)}%
        </div>
        <div className="kpi-sub">
          <span>Share of traffic rejected</span>
        </div>
      </div>

      <div className="kpi-cell">
        <span className="kpi-label">Review Queue</span>
        <div className="kpi-value" style={{ color: reviewCount > 0 ? 'var(--warn)' : 'var(--text-primary)' }}>
          {reviewCount}
        </div>
        <div className="kpi-sub">
          {reviewCount > 0 && onNavigateToReview ? (
            <button type="button" className="kpi-action-link" onClick={onNavigateToReview}>
              Open triage queue <ArrowRight size={12} aria-hidden="true" />
            </button>
          ) : (
            <span>No pending flags</span>
          )}
        </div>
      </div>

      <div className="kpi-cell">
        <span className="kpi-label">Avg Latency</span>
        <div className="kpi-value" style={{ color: latencyColor }}>
          {avgLatency.toFixed(1)}
          <span className="kpi-unit">ms</span>
        </div>
        <div className="kpi-sub">
          <span>P95 {p95Latency.toFixed(1)} ms</span>
        </div>
      </div>
    </section>
  );
};
