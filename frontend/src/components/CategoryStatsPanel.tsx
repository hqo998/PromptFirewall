import React from 'react';
import { MetricsSummary, ThreatCategory } from '../types';
import { Shield, Activity } from 'lucide-react';

interface CategoryStatsPanelProps {
  metrics: MetricsSummary | null;
}

const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  instruction_override: 'Instruction Override',
  system_prompt_spoofing: 'System Prompt Spoofing',
  sql_injection: 'SQL Injection',
  xss: 'Cross-Site Scripting (XSS)',
  log4shell: 'Log4Shell / JNDI',
  command_injection: 'Command Injection',
  obfuscation_evasion: 'Obfuscation & Evasion',
  data_flood: 'Data Flood (>500/4000)',
  benign: 'Benign Traffic',
};

const CATEGORIES_LIST: ThreatCategory[] = [
  'instruction_override',
  'system_prompt_spoofing',
  'sql_injection',
  'xss',
  'log4shell',
  'command_injection',
  'obfuscation_evasion',
  'data_flood',
];

export const CategoryStatsPanel: React.FC<CategoryStatsPanelProps> = ({ metrics }) => {
  const stats = metrics?.category_stats ?? ({} as MetricsSummary['category_stats']);
  const timeline = metrics?.timeline ?? [];

  // Calculate total threats across all categories
  const totalThreatHits = CATEGORIES_LIST.reduce((acc, cat) => acc + (stats[cat]?.count ?? 0), 0);

  // Maximum count for timeline column scaling
  const maxTimelineCount = Math.max(
    1,
    ...timeline.map((point) => point.passed + point.blocked)
  );

  return (
    <div className="stats-grid">
      {/* 1. Category Breakdown Bars */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <Shield size={16} className="card-icon" /> Threat Breakdown by Category
          </span>
          <span className="badge badge-info">8 Attack Families</span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
          {CATEGORIES_LIST.map((cat) => {
            const catMetric = stats[cat] || { count: 0, blocked: 0, block_rate: 0 };
            const count = catMetric.count;
            const blocked = catMetric.blocked;
            const share = totalThreatHits > 0 ? (count / totalThreatHits) * 100 : 0;
            const blockRate = catMetric.block_rate || (count > 0 ? (blocked / count) * 100 : 0);

            return (
              <div key={cat} className="category-bar-row">
                <div className="category-bar-header">
                  <span className="category-name">{CATEGORY_LABELS[cat]}</span>
                  <div className="category-counts">
                    <span>{count.toLocaleString()} hits</span>
                    <span style={{ color: 'var(--text-dim)', margin: '0 4px' }}>|</span>
                    <span style={{ color: 'var(--accent-rose)' }}>{blocked} blocked ({blockRate.toFixed(0)}%)</span>
                  </div>
                </div>
                <div className="progress-track" title={`${share.toFixed(1)}% of threat volume`}>
                  <div
                    className="progress-fill fill-rose"
                    style={{ width: `${Math.max(share > 0 ? 3 : 0, share)}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 2. Timeline Activity Chart */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">
            <Activity size={16} className="card-icon" /> Traffic & Threat Timeline
          </span>
          <div style={{ display: 'flex', gap: '0.75rem', fontSize: '0.75rem' }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
              <span style={{ width: 8, height: 8, backgroundColor: 'var(--accent-emerald)', borderRadius: 2 }} />
              Passed
            </span>
            <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
              <span style={{ width: 8, height: 8, backgroundColor: 'var(--accent-rose)', borderRadius: 2 }} />
              Blocked
            </span>
          </div>
        </div>

        {timeline.length === 0 ? (
          <div style={{ height: 210, display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-dim)', fontSize: '0.85rem' }}>
            Awaiting traffic activity...
          </div>
        ) : (
          <div>
            <div className="timeline-container">
              {timeline.map((point, index) => {
                const total = point.passed + point.blocked;
                const passedHeight = (point.passed / maxTimelineCount) * 100;
                const blockedHeight = (point.blocked / maxTimelineCount) * 100;

                return (
                  <div
                    key={index}
                    className="timeline-col"
                    title={`${point.timestamp}: ${point.passed} passed, ${point.blocked} blocked (Total: ${total})`}
                  >
                    <div
                      className="timeline-bar-blocked"
                      style={{ height: `${blockedHeight}%` }}
                    />
                    <div
                      className="timeline-bar-passed"
                      style={{ height: `${passedHeight}%` }}
                    />
                  </div>
                );
              })}
            </div>
            <div className="timeline-labels">
              <span>{timeline[0]?.timestamp ?? 'Start'}</span>
              <span>Recent Activity (Time-Bucketed)</span>
              <span>{timeline[timeline.length - 1]?.timestamp ?? 'Now'}</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
