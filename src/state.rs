use crate::auth::{AuthState, SessionSigner};
use crate::config::{Config, RuntimeConfigStore};
use crate::db::Database;
use crate::engine::blacklist::BlacklistEngine;
use crate::engine::pipeline::InspectionPipeline;
use crate::engine::vector_store::VectorStore;
use crate::ingress::IngressTrust;
use crate::models::SecurityEvent;
use crate::outbound::{LlmTransport, SsrfSafeHttpTransport};
use crate::proxy::ProxyState;
use crate::rate_limit::{RateLimitState, RateLimiter};
use crate::telemetry::Telemetry;
use axum::extract::FromRef;
use std::sync::Arc;
use tokio::sync::broadcast::Sender;

#[derive(Clone)]
pub struct SecurityHeadersState {
    pub ingress: Arc<IngressTrust>,
    pub cookie_secure: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub vector_store: Arc<VectorStore>,
    pub blacklist: Arc<BlacklistEngine>,
    pub pipeline: Arc<InspectionPipeline>,
    pub sse_tx: Sender<SecurityEvent>,
    pub config: Config,
    pub runtime_config: Arc<RuntimeConfigStore>,
    pub ingress: Arc<IngressTrust>,
    pub transport: Arc<dyn LlmTransport>,
    pub session_signer: Arc<SessionSigner>,
    pub rate_limiter: Arc<RateLimiter>,
    pub login_rate_limiter: Arc<RateLimiter>,
    pub concurrency_limiter: Arc<tokio::sync::Semaphore>,
    pub telemetry: Arc<Telemetry>,
}

impl AppState {
    pub fn try_new(
        db: Database,
        vector_store: Arc<VectorStore>,
        blacklist: Arc<BlacklistEngine>,
        pipeline: Arc<InspectionPipeline>,
        sse_tx: Sender<SecurityEvent>,
        config: Config,
    ) -> Result<Self, String> {
        let runtime_config = Arc::new(RuntimeConfigStore::try_from_config(config.clone())?);
        Ok(Self::new_with_runtime_config(
            db,
            vector_store,
            blacklist,
            pipeline,
            sse_tx,
            config,
            runtime_config,
        ))
    }

    pub fn new(
        db: Database,
        vector_store: Arc<VectorStore>,
        blacklist: Arc<BlacklistEngine>,
        pipeline: Arc<InspectionPipeline>,
        sse_tx: Sender<SecurityEvent>,
        config: Config,
    ) -> Self {
        Self::try_new(db, vector_store, blacklist, pipeline, sse_tx, config)
            .expect("Invalid AppState configuration (check SETTINGS_ENCRYPTION_KEY)")
    }

    pub fn new_with_runtime_config(
        db: Database,
        vector_store: Arc<VectorStore>,
        blacklist: Arc<BlacklistEngine>,
        pipeline: Arc<InspectionPipeline>,
        sse_tx: Sender<SecurityEvent>,
        config: Config,
        runtime_config: Arc<RuntimeConfigStore>,
    ) -> Self {
        let ingress = Arc::new(IngressTrust::new(&config.trusted_proxies));
        let transport: Arc<dyn LlmTransport> = Arc::new(SsrfSafeHttpTransport::new(
            config.upstream_allowed_hosts.clone(),
        ));
        let session_signer = Arc::new(SessionSigner::new(
            config.session_secret.as_deref(),
            config.admin_session_ttl_secs,
            config.cookie_secure,
        ));
        let rate_limiter = Arc::new(RateLimiter::new(
            f64::from(config.rate_limit_rps),
            f64::from(config.rate_limit_burst),
        ));
        // Tight brute-force protection for admin login: 5 req/min steady, burst 10
        let login_rate_limiter = Arc::new(RateLimiter::new_strict_lru(5.0 / 60.0, 10.0, 4096));
        let concurrency_limiter = Arc::new(tokio::sync::Semaphore::new(
            config.max_concurrent_requests.max(1),
        ));
        let telemetry = Arc::new(Telemetry::new());
        pipeline.attach_telemetry(telemetry.clone());
        pipeline.attach_runtime_config(runtime_config.clone());
        pipeline.topic_judge().attach_transport(transport.clone());
        Self {
            db,
            vector_store,
            blacklist,
            pipeline,
            sse_tx,
            config,
            runtime_config,
            ingress,
            transport,
            session_signer,
            rate_limiter,
            login_rate_limiter,
            concurrency_limiter,
            telemetry,
        }
    }

    pub fn with_effective_config(self, effective: Config) -> Self {
        let prev_window = self.runtime_config.snapshot().session_window_secs;
        self.runtime_config.set_live_config(effective.clone());
        self.pipeline.sync_session_tracker(prev_window, &effective);
        self
    }

    pub fn current_config(&self) -> Config {
        self.runtime_config.snapshot()
    }
}

impl FromRef<AppState> for RateLimitState {
    fn from_ref(state: &AppState) -> Self {
        Self {
            ingress: state.ingress.clone(),
            rate_limiter: state.rate_limiter.clone(),
            login_rate_limiter: state.login_rate_limiter.clone(),
            concurrency_limiter: state.concurrency_limiter.clone(),
            telemetry: state.telemetry.clone(),
        }
    }
}

impl FromRef<AppState> for AuthState {
    fn from_ref(state: &AppState) -> Self {
        Self {
            ingress: state.ingress.clone(),
            runtime_config: state.runtime_config.clone(),
            session_signer: state.session_signer.clone(),
            db: state.db.clone(),
            telemetry: state.telemetry.clone(),
        }
    }
}

impl FromRef<AppState> for SecurityHeadersState {
    fn from_ref(state: &AppState) -> Self {
        Self {
            ingress: state.ingress.clone(),
            cookie_secure: state.config.cookie_secure,
        }
    }
}

impl FromRef<AppState> for ProxyState {
    fn from_ref(state: &AppState) -> Self {
        Self {
            ingress: state.ingress.clone(),
            runtime_config: state.runtime_config.clone(),
            auth: AuthState::from_ref(state),
            db: state.db.clone(),
            pipeline: state.pipeline.clone(),
            transport: state.transport.clone(),
            telemetry: state.telemetry.clone(),
        }
    }
}
