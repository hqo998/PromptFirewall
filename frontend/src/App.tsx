import React, { useState, useEffect, useCallback, useRef } from 'react';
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
import { TopicManager } from './components/TopicManager';
import { Playground } from './components/Playground';
import { CorpusManager } from './components/CorpusManager';
import { SettingsPanel } from './components/SettingsPanel';
import { SessionsPanel } from './components/SessionsPanel';
import { BrandMark } from './components/BrandMark';
import { LoginGate } from './components/LoginGate';

import { LogOut, RefreshCw, X } from 'lucide-react';

type TabKey = 'dashboard' | 'review' | 'sessions' | 'playground' | 'profiles' | 'topics' | 'corpus' | 'settings';

const TAB_ROUTES: Record<TabKey, string> = {
  dashboard: '/dashboard',
  review: '/review',
  sessions: '/sessions',
  playground: '/playground',
  profiles: '/profiles',
  topics: '/topics',
  corpus: '/corpus',
  settings: '/settings',
};

const TAB_TITLES: Record<TabKey, string> = {
  dashboard: 'Dashboard',
  review: 'Review Queue',
  sessions: 'Sessions',
  playground: 'Playground',
  profiles: 'Risk Profiles',
  topics: 'Topic Policies',
  corpus: 'Vector Corpus',
  settings: 'Settings',
};

function getInitialTab(): TabKey {
  const path = window.location.pathname.toLowerCase();
  if (path.startsWith('/review')) return 'review';
  if (path.startsWith('/sessions')) return 'sessions';
  if (path.startsWith('/playground')) return 'playground';
  if (path.startsWith('/profiles')) return 'profiles';
  if (path.startsWith('/topics')) return 'topics';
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
  const [isStreamPaused, setIsStreamPaused] = useState<boolean>(false);
  const [pausedQueue, setPausedQueue] = useState<SecurityEvent[]>([]);
  const isStreamPausedRef = useRef<boolean>(false);
  const pausedQueueRef = useRef<SecurityEvent[]>([]);
  const seenEventIdsRef = useRef<Set<string>>(new Set());
  const reviewBannerTimerRef = useRef<number | null>(null);
  const [dashboardCategoryFilter, setDashboardCategoryFilter] = useState<string>('ALL');
  const [dashboardTimeBucket, setDashboardTimeBucket] = useState<string | null>(null);
  const [playgroundIntent, setPlaygroundIntent] = useState<{
    mode?: 'input' | 'output' | 'topics';
    profile?: string;
    nonce: number;
  } | null>(null);
  const [profileManagerTarget, setProfileManagerTarget] = useState<{
    profileName: string;
    nonce: number;
  } | null>(null);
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

  const openPlayground = useCallback(
    (opts?: { mode?: 'input' | 'output' | 'topics'; profile?: string }) => {
      setPlaygroundIntent({
        mode: opts?.mode,
        profile: opts?.profile,
        nonce: Date.now(),
      });
      navigateTab('playground');
    },
    [navigateTab]
  );

  const openProfilePolicy = useCallback(
    (profileName: string) => {
      setProfileManagerTarget({ profileName, nonce: Date.now() });
      navigateTab('profiles');
    },
    [navigateTab]
  );

  const openTopicsTab = useCallback(() => {
    navigateTab('topics');
  }, [navigateTab]);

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

      const loadedEvents = eventsRes.events || [];
      seenEventIdsRef.current = new Set(loadedEvents.map((e) => e.id));
      setEvents(loadedEvents);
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
    isStreamPausedRef.current = isStreamPaused;
  }, [isStreamPaused]);

  useEffect(() => {
    document.title = `${TAB_TITLES[activeTab]} — Prompt Firewall`;
  }, [activeTab]);

  useEffect(() => {
    if (!isConsoleAuthorized) return;
    setIsLoadingEvents(true);
    loadData();

    const interval = setInterval(() => {
      if (!isStreamPausedRef.current) {
        api.getMetrics().then(setMetrics).catch(() => {});
      }
    }, 10000);

    return () => clearInterval(interval);
  }, [isConsoleAuthorized, loadData]);

  useEffect(() => {
    return () => {
      if (reviewBannerTimerRef.current !== null) {
        clearTimeout(reviewBannerTimerRef.current);
      }
    };
  }, []);

  const handleLiveEvent = useCallback((incoming: SecurityEvent) => {
    if (isStreamPausedRef.current) {
      setPausedQueue((prev) => {
        const next = prev.some((e) => e.id === incoming.id)
          ? prev.map((e) => (e.id === incoming.id ? incoming : e))
          : [incoming, ...prev.slice(0, 499)];
        pausedQueueRef.current = next;
        return next;
      });
      return;
    }

    const isNewEvent = !seenEventIdsRef.current.has(incoming.id);
    seenEventIdsRef.current.add(incoming.id);

    setEvents((prev) => {
      if (prev.some((e) => e.id === incoming.id)) {
        return prev.map((e) => (e.id === incoming.id ? incoming : e));
      }
      return [incoming, ...prev.slice(0, 499)];
    });

    if (!isNewEvent) return;

    setMetrics((prev) => {
      if (!prev) return null;
      const isBlocked = incoming.verdict === 'BLOCKED';
      const isRedacted = incoming.verdict === 'REDACTED';
      const isPassed = incoming.verdict === 'PASSED';
      const newTotal = prev.total_inspections + 1;
      const newBlocked = prev.blocked_count + (isBlocked ? 1 : 0);
      const newRedacted = (prev.redacted_count ?? 0) + (isRedacted ? 1 : 0);
      const newPassed = prev.passed_count + (isPassed ? 1 : 0);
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
        redacted_count: newRedacted,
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

  const handleSseUnauthorized = useCallback(() => {
    setAuthSession((prev) => ({ ...prev, authenticated: false }));
  }, []);

  const { isConnected } = useEventStream(handleLiveEvent, isConsoleAuthorized, {
    onLagged: loadData,
    onUnauthorized: handleSseUnauthorized,
  });

  const toggleStreamPause = useCallback(() => {
    if (isStreamPausedRef.current) {
      const queued = pausedQueueRef.current;
      pausedQueueRef.current = [];
      setPausedQueue([]);
      if (queued.length > 0) {
        const seen = new Set(queued.map((e) => e.id));
        for (const id of seen) {
          seenEventIdsRef.current.add(id);
        }
        setEvents((prev) => [...queued, ...prev.filter((e) => !seen.has(e.id))].slice(0, 500));
      }
      setIsStreamPaused(false);
      api.getMetrics().then(setMetrics).catch(() => {});
    } else {
      setIsStreamPaused(true);
    }
  }, []);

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
    if (reviewBannerTimerRef.current !== null) {
      clearTimeout(reviewBannerTimerRef.current);
    }
    reviewBannerTimerRef.current = window.setTimeout(() => setReviewBanner(null), 4000);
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
      <a href="#main-workspace" className="skip-link">
        Skip to main content
      </a>
      <header className="top-nav">
        <div className="brand">
          <span className="brand-icon" aria-hidden="true">
            <BrandMark size={18} />
          </span>
          <h1>Prompt Firewall</h1>
        </div>

        <nav className="nav-tabs" aria-label="Primary">
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'dashboard' ? 'active' : ''}`}
            aria-current={activeTab === 'dashboard' ? 'page' : undefined}
            onClick={() => navigateTab('dashboard')}
          >
            Dashboard
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'review' ? 'active' : ''}`}
            aria-current={activeTab === 'review' ? 'page' : undefined}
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
            aria-current={activeTab === 'sessions' ? 'page' : undefined}
            onClick={() => navigateTab('sessions')}
          >
            Sessions
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'playground' ? 'active' : ''}`}
            aria-current={activeTab === 'playground' ? 'page' : undefined}
            onClick={() => navigateTab('playground')}
          >
            Playground
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'profiles' ? 'active' : ''}`}
            aria-current={activeTab === 'profiles' ? 'page' : undefined}
            onClick={() => navigateTab('profiles')}
          >
            Risk Profiles
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'topics' ? 'active' : ''}`}
            aria-current={activeTab === 'topics' ? 'page' : undefined}
            onClick={() => navigateTab('topics')}
          >
            Topics
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'corpus' ? 'active' : ''}`}
            aria-current={activeTab === 'corpus' ? 'page' : undefined}
            onClick={() => navigateTab('corpus')}
          >
            Vector Corpus
          </button>
          <button
            type="button"
            className={`nav-tab-btn ${activeTab === 'settings' ? 'active' : ''}`}
            aria-current={activeTab === 'settings' ? 'page' : undefined}
            onClick={() => navigateTab('settings')}
          >
            Settings
          </button>
        </nav>

        <div className="nav-actions">
          <span className="profile-indicator" title="Active firewall risk profile">
            Profile <strong>{activeProfileName}</strong>
          </span>

          <button
            type="button"
            className={`connection-status connection-toggle ${isStreamPaused ? 'paused' : ''}`}
            onClick={toggleStreamPause}
            aria-pressed={isStreamPaused}
            title={
              isStreamPaused
                ? `Event stream paused (${pausedQueue.length} queued) — click to resume`
                : isConnected
                ? 'Real-time event stream active — click to pause live updates'
                : 'Event stream disconnected'
            }
          >
            <span
              className={`status-dot ${
                isStreamPaused ? 'paused' : isConnected ? 'connected' : 'disconnected'
              }`}
              aria-hidden="true"
            />
            {isStreamPaused
              ? pausedQueue.length > 0
                ? `Paused (${pausedQueue.length})`
                : 'Paused'
              : isConnected
              ? 'Live'
              : 'Offline'}
          </button>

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

      <main id="main-workspace" className="main-content" tabIndex={-1}>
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
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setReviewBanner(null)}
              aria-label="Dismiss notification"
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        )}

        {activeTab === 'dashboard' && (
          <div className="stack-lg">
            <MetricsCards
              metrics={metrics}
              onNavigateToReview={() => navigateTab('review')}
            />
            <CategoryStatsPanel
              metrics={metrics}
              selectedCategory={dashboardCategoryFilter}
              onSelectCategory={setDashboardCategoryFilter}
              selectedTimeBucket={dashboardTimeBucket}
              onSelectTimeBucket={setDashboardTimeBucket}
            />
            <EventLogTable
              events={events}
              selectedEventId={selectedEventForDrawer?.id}
              externalCategoryFilter={dashboardCategoryFilter}
              onExternalCategoryChange={setDashboardCategoryFilter}
              externalTimeBucket={dashboardTimeBucket}
              onClearExternalTimeBucket={() => setDashboardTimeBucket(null)}
              onSelectEvent={(ev) => setSelectedEventForDrawer(ev)}
              isLoading={isLoadingEvents}
            />
          </div>
        )}

        {activeTab === 'review' && (
          <ReviewQueueView
            events={events}
            selectedEventId={selectedEventForDrawer?.id}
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
            intent={playgroundIntent}
            onConfigureProfile={openProfilePolicy}
            onOpenTopics={openTopicsTab}
            onProfilesChanged={refreshProfiles}
          />
        )}

        {activeTab === 'profiles' && (
          <ProfileManager
            activeProfileId={activeProfileId}
            targetProfile={profileManagerTarget}
            onProfileActivated={handleProfileActivated}
            onProfilesChanged={refreshProfiles}
            onOpenTopics={openTopicsTab}
          />
        )}

        {activeTab === 'topics' && (
          <TopicManager
            profiles={profiles}
            onProfilesChanged={refreshProfiles}
            onTestInPlayground={(profileName?: string) =>
              openPlayground({ mode: 'topics', profile: profileName })
            }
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
