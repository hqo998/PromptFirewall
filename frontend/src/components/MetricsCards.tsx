import React from 'react';
import { MetricsSummary } from '../types';
import { ShieldCheck, ShieldAlert, ListFilter, Zap } from 'lucide-react';

interface MetricsCardsProps {
  metrics: MetricsSummary | null;
  onNavigateToReview?: () => void;
}

export const MetricsCards: React.FC<MetricsCardsProps> = ({ metrics, onNavigateToReview }) => {
  const total = metrics?.total_inspections ?? 0;
  const passed = metrics?.passed_count ?? 0;
  const blocked = metrics?.blocked_count ?? 0;
  const blockRate = metrics?.block_rate_pct ?? (total > 0 ? (blocked / total) * 100 : 0);
  const reviewCount = metrics?.review_queue_count ?? 0;
  const avgLatency = metrics?.avg_latency_ms ?? 0;
  const p95Latency = metrics?.p95_latency_ms ?? 0;

  // Block rate color coding
  let blockRateColor = 'var(--accent-emerald)';
  if (blockRate > 25) {
    blockRateColor = 'var(--accent-rose)';
  } else if (blockRate > 10) {
    blockRateColor = 'var(--accent-amber)';
  }

  // Latency health indicator
  let latencyStatus = 'Fast';
  let latencyColor = 'var(--accent-emerald)';
  if (avgLatency > 50 || p95Latency > 150) {
    latencyStatus = 'Degraded';
    latencyColor = 'var(--accent-rose)';
  } else if (avgLatency > 20 || p95Latency > 60) {
    latencyStatus = 'Elevated';
    latencyColor = 'var(--accent-amber)';
  }

  return (
    <div className="metrics-grid">
      {/* 1. Total Inspections */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <ShieldCheck size={16} className="card-icon" /> Total Inspections
          </span>
          <span className="badge badge-info">Real-time</span>
        </div>
        <div className="card-value">{total.toLocaleString()}</div>
        <div className="card-subtitle">
          <span style={{ color: 'var(--accent-emerald)' }}>✓ {passed.toLocaleString()} passed</span>
          <span style={{ color: 'var(--text-dim)' }}>•</span>
          <span style={{ color: 'var(--accent-rose)' }}>✗ {blocked.toLocaleString()} blocked</span>
        </div>
      </div>

      {/* 2. Block Rate */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <ShieldAlert size={16} className="card-icon" /> Block Rate
          </span>
          <span className="badge" style={{ color: blockRateColor, borderColor: blockRateColor }}>
            {blockRate > 25 ? 'High Alert' : blockRate > 10 ? 'Moderate' : 'Nominal'}
          </span>
        </div>
        <div className="card-value" style={{ color: blockRateColor }}>
          {blockRate.toFixed(1)}%
        </div>
        <div className="card-subtitle">
          <span>{blocked.toLocaleString()} malicious prompts stopped</span>
        </div>
      </div>

      {/* 3. Review Queue */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <ListFilter size={16} className="card-icon" /> Review Queue
          </span>
          {reviewCount > 0 ? (
            <button
              onClick={onNavigateToReview}
              className="badge badge-flagged"
              style={{ cursor: 'pointer', border: '1px solid var(--accent-amber-border)' }}
            >
              Action Needed
            </button>
          ) : (
            <span className="badge badge-passed">Clear</span>
          )}
        </div>
        <div className="card-value" style={{ color: reviewCount > 0 ? 'var(--accent-amber)' : 'inherit' }}>
          {reviewCount}
        </div>
        <div className="card-subtitle">
          {reviewCount > 0 ? (
            <span
              onClick={onNavigateToReview}
              style={{ color: 'var(--accent-amber)', cursor: 'pointer', textDecoration: 'underline' }}
            >
              Triage {reviewCount} flagged prompts &gt;
            </span>
          ) : (
            <span>No pending borderline or length flags</span>
          )}
        </div>
      </div>

      {/* 4. Latency Health */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <Zap size={16} className="card-icon" /> Pipeline Latency
          </span>
          <span className="badge" style={{ color: latencyColor, borderColor: latencyColor }}>
            {latencyStatus}
          </span>
        </div>
        <div className="card-value">
          {avgLatency.toFixed(1)} <span style={{ fontSize: '1rem', color: 'var(--text-muted)' }}>ms</span>
        </div>
        <div className="card-subtitle">
          <span>P95: <strong>{p95Latency.toFixed(1)} ms</strong> (Target: &lt;50ms)</span>
        </div>
      </div>
    </div>
  );
};
