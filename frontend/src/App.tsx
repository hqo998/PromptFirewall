import React, { useState, useEffect, useCallback } from 'react';
import { SecurityEvent, MetricsSummary, RiskProfile } from './types';
import { api } from './api/client';
import { useEventStream } from './api/useEventStream';

// Components
import { MetricsCards } from './components/MetricsCards';
import { CategoryStatsPanel } from './components/CategoryStatsPanel';
import { EventLogTable } from './components/EventLogTable';
import { EventInspectorDrawer } from './components/EventInspectorDrawer';
import { ReviewQueueView } from './components/ReviewQueueView';
import { ProfileManager } from './components/ProfileManager';
import { Playground } from './components/Playground';
import { CorpusManager } from './components/CorpusManager';

// Icons
import {
  ShieldAlert,
  LayoutDashboard,
  ListFilter,
  Zap,
  Sliders,
  Database,
  RefreshCw,
} from 'lucide-react';

type TabKey = 'dashboard' | 'review' | 'playground' | 'profiles' | 'corpus';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabKey>('dashboard');
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null);
  const [profiles, setProfiles] = useState<RiskProfile[]>([]);
  const [activeProfileName, setActiveProfileName] = useState<string>('default');
  const [activeProfileId, setActiveProfileId] = useState<string>('');
  const [selectedEventForDrawer, setSelectedEventForDrawer] = useState<SecurityEvent | null>(null);
  const [isLoadingEvents, setIsLoadingEvents] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  // Load initial events & metrics
  const loadData = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [eventsRes, metricsRes, profilesRes, healthRes] = await Promise.all([
        api.getEvents({ limit: 100 }),
        api.getMetrics().catch(() => null),
        api.getProfiles().catch(() => []),
        api.health().catch(() => null),
      ]);

      setEvents(eventsRes.events || []);
      if (metricsRes) setMetrics(metricsRes);
      if (profilesRes.length > 0) {
        setProfiles(profilesRes);
        const active = profilesRes.find((p) => p.is_active);
        if (active) {
          setActiveProfileId(active.id);
          setActiveProfileName(active.name);
        }
      }
      if (healthRes?.active_profile) {
        setActiveProfileName(healthRes.active_profile);
      }
    } catch (err) {
      console.error('Error fetching initial firewall data', err);
    } finally {
      setIsRefreshing(false);
      setIsLoadingEvents(false);
    }
  }, []);

  useEffect(() => {
    setIsLoadingEvents(true);
    loadData();

    // Periodic metrics refresh every 10 seconds
    const interval = setInterval(() => {
      api.getMetrics().then(setMetrics).catch(() => {});
    }, 10000);

    return () => clearInterval(interval);
  }, [loadData]);

  // Real-time SSE stream handler
  const handleLiveEvent = useCallback((incoming: SecurityEvent) => {
    setEvents((prev) => {
      // Avoid duplicate event IDs
      if (prev.some((e) => e.id === incoming.id)) {
        return prev.map((e) => (e.id === incoming.id ? incoming : e));
      }
      // Prepend newest event, cap at 500 items
      return [incoming, ...prev.slice(0, 499)];
    });

    // Increment live counters optimistically
    setMetrics((prev) => {
      if (!prev) return null;
      const isBlocked = incoming.verdict === 'BLOCKED';
      const newTotal = prev.total_inspections + 1;
      const newBlocked = prev.blocked_count + (isBlocked ? 1 : 0);
      const newPassed = prev.passed_count + (isBlocked ? 0 : 1);
      const isPending = incoming.review_status === 'pending' || incoming.review_status === 'unreviewed';
      const isReviewFlagged = Boolean(incoming.flagged_for_review) || (incoming.raw_prompt?.length ?? 0) > 500;
      const newReviewCount =
        prev.review_queue_count + (isReviewFlagged && isPending ? 1 : 0);

      // Category update
      const cat = incoming.primary_category;
      const currentCat = prev.category_stats[cat] || { count: 0, blocked: 0, block_rate: 0 };
      const updatedCatCount = currentCat.count + 1;
      const updatedCatBlocked = currentCat.blocked + (isBlocked ? 1 : 0);

      return {
        ...prev,
        total_inspections: newTotal,
        passed_count: newPassed,
        blocked_count: newBlocked,
        block_rate_pct: newTotal > 0 ? (newBlocked / newTotal) * 100 : 0,
        review_queue_count: newReviewCount,
        category_stats: {
          ...prev.category_stats,
          [cat]: {
            count: updatedCatCount,
            blocked: updatedCatBlocked,
            block_rate: (updatedCatBlocked / updatedCatCount) * 100,
          },
        },
      };
    });
  }, []);

  const { isConnected } = useEventStream(handleLiveEvent);

  const handleEventUpdated = (updated: SecurityEvent) => {
    setEvents((prev) => prev.map((e) => (e.id === updated.id ? updated : e)));
    if (selectedEventForDrawer?.id === updated.id) {
      setSelectedEventForDrawer(updated);
    }
    // Refresh metrics summary
    api.getMetrics().then(setMetrics).catch(() => {});
  };

  const handleProfileActivated = (newProfileId: string) => {
    setActiveProfileId(newProfileId);
    api.getProfiles().then((list) => {
      setProfiles(list);
      const activated = list.find((p) => p.id === newProfileId);
      if (activated) setActiveProfileName(activated.name);
    });
  };

  const pendingReviewCount = events.filter((e) => {
    const isPending = e.review_status === 'pending' || e.review_status === 'unreviewed';
    return (Boolean(e.flagged_for_review) || (e.raw_prompt?.length ?? 0) > 500) && isPending;
  }).length;

  return (
    <div className="app-container">
      {/* Top Navigation Bar */}
      <header className="top-nav">
        {/* Brand */}
        <div className="brand">
          <div className="brand-logo">
            <ShieldAlert size={20} />
          </div>
          <div className="brand-text">
            <h1>
              AI FIREWALL
              <span className="brand-badge">SOC Console</span>
            </h1>
          </div>
        </div>

        {/* View Tabs */}
        <nav className="nav-tabs">
          <button
            className={`nav-tab-btn ${activeTab === 'dashboard' ? 'active' : ''}`}
            onClick={() => setActiveTab('dashboard')}
          >
            <LayoutDashboard size={15} /> Dashboard
          </button>
          <button
            className={`nav-tab-btn ${activeTab === 'review' ? 'active' : ''}`}
            onClick={() => setActiveTab('review')}
          >
            <ListFilter size={15} /> Review Queue
            {pendingReviewCount > 0 && (
              <span className="nav-tab-badge">{pendingReviewCount}</span>
            )}
          </button>
          <button
            className={`nav-tab-btn ${activeTab === 'playground' ? 'active' : ''}`}
            onClick={() => setActiveTab('playground')}
          >
            <Zap size={15} /> Playground
          </button>
          <button
            className={`nav-tab-btn ${activeTab === 'profiles' ? 'active' : ''}`}
            onClick={() => setActiveTab('profiles')}
          >
            <Sliders size={15} /> Risk Profiles
          </button>
          <button
            className={`nav-tab-btn ${activeTab === 'corpus' ? 'active' : ''}`}
            onClick={() => setActiveTab('corpus')}
          >
            <Database size={15} /> Vector Corpus
          </button>
        </nav>

        {/* Right Info & Connection Status */}
        <div className="nav-actions">
          {/* Active Profile Pill */}
          <div className="active-profile-pill" title="Currently enforced firewall profile">
            Profile: <strong>{activeProfileName}</strong>
          </div>

          {/* SSE Pulse Indicator */}
          <div className="connection-status" title={isConnected ? 'Real-time SSE stream connected' : 'Connecting to SSE stream...'}>
            <span className={`status-dot ${isConnected ? 'connected' : 'disconnected'}`} />
            <span>{isConnected ? 'LIVE SSE' : 'OFFLINE'}</span>
          </div>

          {/* Manual Refresh Button */}
          <button
            className="btn btn-secondary btn-xs"
            onClick={loadData}
            disabled={isRefreshing}
            title="Refresh metrics & events"
          >
            <RefreshCw size={13} className={isRefreshing ? 'spin' : ''} />
          </button>
        </div>
      </header>

      {/* Main Content Viewport */}
      <main className="main-content">
        {activeTab === 'dashboard' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            <MetricsCards
              metrics={metrics}
              onNavigateToReview={() => setActiveTab('review')}
            />
            <CategoryStatsPanel metrics={metrics} />
            <EventLogTable
              events={events}
              onSelectEvent={(ev) => setSelectedEventForDrawer(ev)}
              isLoading={isLoadingEvents}
            />
          </div>
        )}

        {activeTab === 'review' && (
          <ReviewQueueView
            events={events}
            activeProfileId={activeProfileId}
            onSelectEvent={(ev) => setSelectedEventForDrawer(ev)}
            onEventUpdated={handleEventUpdated}
          />
        )}

        {activeTab === 'playground' && (
          <Playground
            activeProfileId={activeProfileName}
            profiles={profiles}
          />
        )}

        {activeTab === 'profiles' && (
          <ProfileManager
            activeProfileId={activeProfileId}
            onProfileActivated={handleProfileActivated}
          />
        )}

        {activeTab === 'corpus' && <CorpusManager />}
      </main>

      {/* Deep-Dive Event Inspector Drawer */}
      {selectedEventForDrawer && (
        <EventInspectorDrawer
          event={selectedEventForDrawer}
          onClose={() => setSelectedEventForDrawer(null)}
          onReviewSubmitted={handleEventUpdated}
        />
      )}
    </div>
  );
};
