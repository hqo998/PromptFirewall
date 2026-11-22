import React, { useState, useEffect, useCallback } from 'react';
import { AuthSessionStatus, SecurityEvent, MetricsSummary, RiskProfile } from './types';
import { api, setUnauthorizedHandler } from './api/client';
import { useEventStream } from './api/useEventStream';
import { isEventPendingReview } from './utils/format';

import { MetricsCards } from './components/MetricsCards';
import { CategoryStatsPanel } from './components/CategoryStatsPanel';
import { EventLogTable } from './components/EventLogTable';
import { EventInspectorDrawer } from './components/EventInspectorDrawer';
import { ReviewQueueView } from './components/ReviewQueueView';
import { ProfileManager } from './components/ProfileManager';
import { Playground } from './components/Playground';
import { CorpusManager } from './components/CorpusManager';
import { SettingsPanel } from './components/SettingsPanel';
import { SessionsPanel } from './components/SessionsPanel';
import { BrandMark } from './components/BrandMark';
import { LoginGate } from './components/LoginGate';

import { LogOut, RefreshCw } from 'lucide-react';

type TabKey = 'dashboard' | 'review' | 'sessions' | 'playground' | 'profiles' | 'corpus' | 'settings';

const TAB_ROUTES: Record<TabKey, string> = {
  dashboard: '/dashboard',
  review: '/review',
  sessions: '/sessions',
  playground: '/playground',
  profiles: '/profiles',
  corpus: '/corpus',
  settings: '/settings',
};

function getInitialTab(): TabKey {
  const path = window.location.pathname.toLowerCase();
  if (path.startsWith('/review')) return 'review';
  if (path.startsWith('/sessions')) return 'sessions';
  if (path.startsWith('/playground')) return 'playground';
  if (path.startsWith('/profiles')) return 'profiles';
  if (path.startsWith('/corpus')) return 'corpus';
  if (path.startsWith('/settings')) return 'settings';
  return 'dashboard';
}

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabKey>(getInitialTab);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null);
  const [profiles, setProfiles] = useState<RiskProfile[]>([]);
  const [activeProfileName, setActiveProfileName] = useState<string>('default');
  const [activeProfileId, setActiveProfileId] = useState<string>('');
  const [selectedEventForDrawer, setSelectedEventForDrawer] = useState<SecurityEvent | null>(null);
  const [reviewBanner, setReviewBanner] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [isLoadingEvents, setIsLoadingEvents] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [authChecked, setAuthChecked] = useState<boolean>(false);
  const [authSession, setAuthSession] = useState<AuthSessionStatus>({
    auth_required: false,
    authenticated: true,
    admin_configured: false,
  });

  const isConsoleAuthorized = authChecked && (!authSession.auth_required || authSession.authenticated);

  const navigateTab = useCallback((tab: TabKey) => {
    setActiveTab(tab);
    const targetPath = TAB_ROUTES[tab];
    if (window.location.pathname !== targetPath) {
      window.history.replaceState(null, '', targetPath);
    }
  }, []);

  const refreshProfiles = useCallback(async () => {
    try {
      const profilesRes = await api.getProfiles();
      if (profilesRes.length > 0) {
        setProfiles(profilesRes);
        const active = profilesRes.find((p) => p.is_active);
        if (active) {
          setActiveProfileId(active.id);
          setActiveProfileName(active.name);
        }
      }
    } catch (err) {
      console.error('Error refreshing profiles', err);
    }
  }, []);

  const loadData = useCallback(async () => {
    setIsRefreshing(true);
    setLoadError(null);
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
      setLoadError(`Unable to reach firewall API (${String(err)}).`);
    } finally {
      setIsRefreshing(false);
      setIsLoadingEvents(false);
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthSession((prev) => ({ ...prev, auth_required: true, authenticated: false }));
    });
    api
      .getAuthSession()
      .then((session) => {
        setAuthSession(session);
        setAuthChecked(true);
      })
      .catch(() => {
        setAuthChecked(true);
      });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    if (!isConsoleAuthorized) return;
    setIsLoadingEvents(true);
    loadData();

    const interval = setInterval(() => {
      api.getMetrics().then(setMetrics).catch(() => {});
    }, 10000);

    return () => clearInterval(interval);
  }, [isConsoleAuthorized, loadData]);

  const handleLiveEvent = useCallback((incoming: SecurityEvent) => {
    setEvents((prev) => {
      if (prev.some((e) => e.id === incoming.id)) {
        return prev.map((e) => (e.id === incoming.id ? incoming : e));
      }
      return [incoming, ...prev.slice(0, 499)];
    });

    setMetrics((prev) => {
      if (!prev) return null;
      const isBlocked = incoming.verdict === 'BLOCKED';
      const newTotal = prev.total_inspections + 1;
      const newBlocked = prev.blocked_count + (isBlocked ? 1 : 0);
      const newPassed = prev.passed_count + (isBlocked ? 0 : 1);
      const newReviewCount =
        prev.review_queue_count + (isEventPendingReview(incoming) ? 1 : 0);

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

  const { isConnected } = useEventStream(handleLiveEvent, isConsoleAuthorized);

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // Ignore logout network error
    }
    setAuthSession((prev) => ({ ...prev, authenticated: false }));
    setEvents([]);
    setMetrics(null);
  };

  const handleEventUpdated = (updated: SecurityEvent) => {
    setEvents((prev) => prev.map((e) => (e.id === updated.id ? updated : e)));
    if (selectedEventForDrawer?.id === updated.id) {
      setSelectedEventForDrawer(updated);
    }
    api.getMetrics().then(setMetrics).catch(() => {});
  };

  const handleDrawerReviewSubmitted = (updated: SecurityEvent) => {
    handleEventUpdated(updated);
    setReviewBanner(
      `Event ${updated.id.slice(0, 12)} marked as ${updated.review_status.replace('_', ' ')}.`
    );
    window.setTimeout(() => setReviewBanner(null), 4000);
  };

  const handleProfileActivated = (newProfileId: string) => {
    setActiveProfileId(newProfileId);
    refreshProfiles();
  };

  const pendingReviewCount =
    metrics?.review_queue_count ?? events.filter(isEventPendingReview).length;

  if (!authChecked) {
    return (
      <div className="app-container" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <span className="panel-meta">Checking session status...</span>
      </div>
    );
  }

  if (authSession.auth_required && !authSession.authenticated) {
    return (
      <LoginGate
        adminConfigured={authSession.admin_configured}
        onAuthenticated={() =>
          setAuthSession((prev) => ({ ...prev, authenticated: true }))
        }
      />
    );
  }

  return (
    <div className="app-container">
      <header className="top-nav">
        <div className="brand">
          <span className="brand-icon" aria-hidden="true">
            <BrandMark size={18} />
          </span>
          <h1>Prompt Firewall</h1>
        </div>

        <nav className="nav-tabs" aria-label="Primary navigation">
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'dashboard' ? 'active' : ''}`}
            onClick={() => navigateTab('dashboard')}
          >
            Dashboard
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'review' ? 'active' : ''}`}
            onClick={() => navigateTab('review')}
          >
            Review Queue
            {pendingReviewCount > 0 && (
              <span className="nav-tab-count">{pendingReviewCount}</span>
            )}
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'sessions' ? 'active' : ''}`}
            onClick={() => navigateTab('sessions')}
          >
            Sessions
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'playground' ? 'active' : ''}`}
            onClick={() => navigateTab('playground')}
          >
            Playground
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'profiles' ? 'active' : ''}`}
            onClick={() => navigateTab('profiles')}
          >
            Risk Profiles
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'corpus' ? 'active' : ''}`}
            onClick={() => navigateTab('corpus')}
          >
            Vector Corpus
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'settings' ? 'active' : ''}`}
            onClick={() => navigateTab('settings')}
          >
            Settings
          </button>
        </nav>

        <div className="nav-actions">
          <span className="profile-indicator" title="Active firewall risk profile">
            Profile <strong>{activeProfileName}</strong>
          </span>

          <span
            className="connection-status"
            title={isConnected ? 'Real-time event stream connected' : 'Event stream disconnected'}
          >
            <span className={`status-dot ${isConnected ? 'connected' : 'disconnected'}`} aria-hidden="true" />
            {isConnected ? 'Live' : 'Offline'}
          </span>

          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={loadData}
            disabled={isRefreshing}
            aria-label="Refresh metrics and events"
            title="Refresh metrics & events"
          >
            <RefreshCw size={14} className={isRefreshing ? 'spin' : ''} aria-hidden="true" />
          </button>

          {authSession.auth_required && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleLogout}
              aria-label="Sign out"
              title="Sign out of admin session"
            >
              <LogOut size={14} aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      <main className="main-content">
        {loadError && (
          <div className="alert-bar error" role="alert">
            <span>{loadError}</span>
            <button type="button" className="btn btn-secondary btn-sm" onClick={loadData}>
              Retry
            </button>
          </div>
        )}

        {reviewBanner && (
          <div className="alert-bar success" role="status">
            <span>{reviewBanner}</span>
          </div>
        )}

        {activeTab === 'dashboard' && (
          <div className="stack-lg">
            <MetricsCards
              metrics={metrics}
              onNavigateToReview={() => navigateTab('review')}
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

        {activeTab === 'sessions' && (
          <SessionsPanel
            events={events}
            onSelectEvent={(ev) => setSelectedEventForDrawer(ev)}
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

        {activeTab === 'settings' && <SettingsPanel />}
      </main>

      <EventInspectorDrawer
        event={selectedEventForDrawer}
        profiles={profiles}
        onClose={() => setSelectedEventForDrawer(null)}
        onReviewSubmitted={handleDrawerReviewSubmitted}
        onProfileUpdated={refreshProfiles}
      />
    </div>
  );
};
