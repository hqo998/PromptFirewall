use crate::config::RuntimeConfigStore;
use crate::db::Database;
use crate::ingress::{IngressTrust, PeerIp};
use crate::telemetry::Telemetry;
use axum::{
    Extension, Json,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use cookie::{Cookie, SameSite};
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

pub const ADMIN_SESSION_COOKIE: &str = "pf_admin_session";

static EPHEMERAL_CMP_KEY: LazyLock<hmac::Key> = LazyLock::new(|| {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("OS CSPRNG unavailable for EPHEMERAL_CMP_KEY");
    hmac::Key::new(hmac::HMAC_SHA256, &bytes)
});

/// Constant-time string comparison via HMAC-SHA256 tag verification (no length leakage).
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let tag_a = hmac::sign(&EPHEMERAL_CMP_KEY, a.as_bytes());
    hmac::verify(&EPHEMERAL_CMP_KEY, b.as_bytes(), tag_a.as_ref()).is_ok()
}

const MAX_REVOKED_NONCES: usize = 4096;

/// HMAC-SHA256 signer for `HttpOnly` admin operator console session cookies.
#[derive(Clone)]
pub struct SessionSigner {
    key: hmac::Key,
    ttl_secs: u64,
    cookie_secure: bool,
    revoked_nonces: Arc<Mutex<HashMap<String, i64>>>,
}

impl SessionSigner {
    pub fn new(session_secret: Option<&str>, ttl_secs: u64, cookie_secure: bool) -> Self {
        let mut raw_key = [0u8; 32];
        if let Some(secret) = session_secret.map(str::trim).filter(|s| !s.is_empty()) {
            let d = digest(&SHA256, secret.as_bytes());
            raw_key.copy_from_slice(d.as_ref());
        } else {
            SystemRandom::new()
                .fill(&mut raw_key)
                .expect("OS CSPRNG unavailable for SessionSigner");
        }
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &raw_key),
            ttl_secs: ttl_secs.max(60),
            cookie_secure,
            revoked_nonces: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn issue_token(&self) -> Result<String, &'static str> {
        let exp = chrono::Utc::now().timestamp() + (self.ttl_secs as i64);
        let mut nonce_bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| "OS CSPRNG unavailable")?;
        let nonce_hex = hex::encode(nonce_bytes);
        let payload = format!("{}.{}", exp, nonce_hex);
        let sig = hmac::sign(&self.key, payload.as_bytes());
        Ok(format!("{}.{}", payload, hex::encode(sig.as_ref())))
    }

    pub fn verify_token(&self, token: &str) -> bool {
        let mut parts = token.trim().splitn(3, '.');
        let (Some(exp_str), Some(nonce_hex), Some(sig_hex)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if nonce_hex.is_empty() || sig_hex.is_empty() {
            return false;
        }
        let Ok(exp) = exp_str.parse::<i64>() else {
            return false;
        };
        let now = chrono::Utc::now().timestamp();
        if exp <= now {
            return false;
        }
        let Ok(sig_bytes) = hex::decode(sig_hex) else {
            return false;
        };
        let payload = format!("{}.{}", exp_str, nonce_hex);
        if hmac::verify(&self.key, payload.as_bytes(), &sig_bytes).is_err() {
            return false;
        }
        let guard = self.revoked_nonces.lock().unwrap_or_else(|e| e.into_inner());
        !guard.contains_key(nonce_hex)
    }

    /// Revokes a verified token's nonce until its expiration timestamp.
    pub fn revoke_token(&self, token: &str) {
        let mut parts = token.trim().splitn(3, '.');
        let (Some(exp_str), Some(nonce_hex), Some(sig_hex)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return;
        };
        let Ok(exp) = exp_str.parse::<i64>() else {
            return;
        };
        let Ok(sig_bytes) = hex::decode(sig_hex) else {
            return;
        };
        let payload = format!("{}.{}", exp_str, nonce_hex);
        if hmac::verify(&self.key, payload.as_bytes(), &sig_bytes).is_err() {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        if exp <= now {
            return;
        }
        let mut guard = self.revoked_nonces.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, &mut v| v > now);
        if guard.len() >= MAX_REVOKED_NONCES
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, v)| **v)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest);
        }
        guard.insert(nonce_hex.to_string(), exp);
    }

    pub fn build_session_cookie(&self, is_https: bool) -> Result<String, &'static str> {
        let token = self.issue_token()?;
        Ok(Cookie::build((ADMIN_SESSION_COOKIE, token))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Strict)
            .secure(self.cookie_secure || is_https)
            .max_age(cookie::time::Duration::seconds(self.ttl_secs as i64))
            .build()
            .to_string())
    }

    pub fn build_clear_cookie(&self, is_https: bool) -> String {
        Cookie::build((ADMIN_SESSION_COOKIE, ""))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Strict)
            .secure(self.cookie_secure || is_https)
            .max_age(cookie::time::Duration::seconds(0))
            .build()
            .to_string()
    }
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("bearer ") {
        let tok = raw[7..].trim();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

pub fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Ok(parsed) = Cookie::parse(pair.trim())
                && parsed.name() == name
            {
                return Some(parsed.value().to_string());
            }
        }
    }
    None
}

#[derive(Clone)]
pub struct AuthState {
    pub ingress: Arc<IngressTrust>,
    pub runtime_config: Arc<RuntimeConfigStore>,
    pub session_signer: Arc<SessionSigner>,
    pub db: Database,
    pub telemetry: Arc<Telemetry>,
}

fn has_valid_admin_cookie(state: &AuthState, headers: &HeaderMap) -> bool {
    extract_cookie_value(headers, ADMIN_SESSION_COOKIE)
        .is_some_and(|tok| state.session_signer.verify_token(&tok))
}

fn auth_err(status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(json!({ "error": msg })))
}

fn auth_fail(
    state: &AuthState,
    status: StatusCode,
    msg: &str,
) -> (StatusCode, Json<serde_json::Value>) {
    state.telemetry.inc_auth_failure();
    auth_err(status, msg)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminAuthKind {
    Unauthenticated,
    Bearer,
    Cookie,
}

/// Shared admin-tier authorization check for `/api/*`, `/v1/corpus`, and authenticated `/metrics`.
/// Returns the winning `AdminAuthKind` so callers know whether cookie-based CSRF checks apply.
pub fn is_admin_authorized(
    state: &AuthState,
    headers: &HeaderMap,
) -> Result<AdminAuthKind, (StatusCode, Json<serde_json::Value>)> {
    let boot = state.runtime_config.boot_defaults();
    let api_key = boot.firewall_api_key.as_deref();
    let admin_key = boot.firewall_admin_key.as_deref();

    if api_key.is_none() && admin_key.is_none() {
        return Ok(AdminAuthKind::Unauthenticated);
    }

    let Some(expected_admin) = admin_key else {
        return Err(auth_fail(
            state,
            StatusCode::FORBIDDEN,
            "Admin access requires FIREWALL_ADMIN_KEY to be configured",
        ));
    };

    if let Some(token) = extract_bearer_token(headers) {
        if constant_time_eq(token, expected_admin) {
            return Ok(AdminAuthKind::Bearer);
        }
        if has_valid_admin_cookie(state, headers) {
            return Ok(AdminAuthKind::Cookie);
        }
        if api_key.is_some_and(|k| constant_time_eq(token, k)) {
            return Err(auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Data-plane API key is not authorized for admin routes",
            ));
        }
    } else if has_valid_admin_cookie(state, headers) {
        return Ok(AdminAuthKind::Cookie);
    }

    Err(auth_fail(
        state,
        StatusCode::UNAUTHORIZED,
        "Unauthorized: Admin authentication required",
    ))
}

/// Caller authentication context attached by `data_plane_auth_middleware`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerAuth {
    pub is_admin: bool,
    pub auth_enabled: bool,
}

impl Default for CallerAuth {
    fn default() -> Self {
        Self {
            is_admin: true,
            auth_enabled: false,
        }
    }
}

/// Protects data-plane endpoints (`/v1/inspect*`, `/v1/chat/completions`, `/v1/models`, `/v1/health`).
/// Accepts `FIREWALL_API_KEY`, `FIREWALL_ADMIN_KEY`, or a valid `pf_admin_session` cookie.
pub async fn data_plane_auth_middleware(
    State(state): State<AuthState>,
    mut req: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let boot = state.runtime_config.boot_defaults();
    let api_key = boot.firewall_api_key.as_deref();
    let admin_key = boot.firewall_admin_key.as_deref();

    if api_key.is_none() && admin_key.is_none() {
        req.extensions_mut().insert(CallerAuth {
            is_admin: true,
            auth_enabled: false,
        });
        return Ok(next.run(req).await);
    }

    let peer_ip = req.extensions().get::<PeerIp>().and_then(|p| p.0);
    let headers = req.headers();
    let method = req.method().clone();
    // Explicit Bearer credentials take precedence over ambient session cookies.
    if let Some(token) = extract_bearer_token(headers) {
        if admin_key.is_some_and(|k| constant_time_eq(token, k)) {
            req.extensions_mut().insert(CallerAuth {
                is_admin: true,
                auth_enabled: true,
            });
            return Ok(next.run(req).await);
        }
        if api_key.is_some_and(|k| constant_time_eq(token, k)) {
            req.extensions_mut().insert(CallerAuth {
                is_admin: false,
                auth_enabled: true,
            });
            return Ok(next.run(req).await);
        }
    }
    if admin_key.is_some() && has_valid_admin_cookie(&state, headers) {
        let is_https = boot.cookie_secure || state.ingress.request_is_https(peer_ip, headers);
        verify_cookie_csrf(&state, &method, headers, is_https)?;
        req.extensions_mut().insert(CallerAuth {
            is_admin: true,
            auth_enabled: true,
        });
        return Ok(next.run(req).await);
    }

    Err(auth_fail(
        &state,
        StatusCode::UNAUTHORIZED,
        "Unauthorized: Missing or invalid API key",
    ))
}

/// Enforce monotonic security posture on data-plane requests when auth is enabled.
/// Non-admin callers cannot override the active profile, set `skip_judge=true`, or weaken DLP
/// below the active profile.
pub async fn enforce_data_plane_overrides(
    state: &AuthState,
    caller: CallerAuth,
    requested_profile: Option<&str>,
    requested_dlp: Option<crate::models::DlpMode>,
    skip_judge: bool,
) -> Result<Option<crate::models::DlpMode>, (StatusCode, Json<serde_json::Value>)> {
    if !caller.auth_enabled
        || caller.is_admin
        || state
            .runtime_config
            .boot_defaults()
            .allow_data_plane_profile_override
    {
        return Ok(requested_dlp);
    }

    if skip_judge {
        return Err(auth_fail(
            state,
            StatusCode::FORBIDDEN,
            "Forbidden: Non-admin callers cannot set skip_judge=true",
        ));
    }

    if requested_profile
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return Err(auth_fail(
            state,
            StatusCode::FORBIDDEN,
            "Forbidden: Non-admin callers cannot override profile",
        ));
    }

    let db = state.db.clone();
    let active_prof = tokio::task::spawn_blocking(move || {
        db.get_active_profile()
            .unwrap_or_else(|_| crate::models::RiskProfile::default_preset())
    })
    .await
    .map_err(|_| auth_err(StatusCode::INTERNAL_SERVER_ERROR, "Profile lookup failed"))?;

    if let Some(req_dlp) = requested_dlp {
        if req_dlp.rank() < active_prof.dlp_mode.rank() {
            return Err(auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Non-admin callers cannot weaken DLP mode below active profile",
            ));
        }
        return Ok(Some(req_dlp));
    }

    Ok(None)
}

fn verify_cookie_csrf(
    state: &AuthState,
    method: &axum::http::Method,
    headers: &HeaderMap,
    is_https: bool,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    ) {
        return Ok(());
    }
    let mut has_same_origin_proof = false;
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let sfs_norm = sfs.trim().to_ascii_lowercase();
        if sfs_norm != "same-origin" {
            return Err(auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Cross-site cookie request rejected",
            ));
        }
        has_same_origin_proof = true;
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let origin_trimmed = origin.trim();
        let parsed_origin = reqwest::Url::parse(origin_trimmed).map_err(|_| {
            auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Invalid Origin header on cookie-authenticated request",
            )
        })?;
        if !matches!(parsed_origin.scheme(), "http" | "https")
            || !parsed_origin.username().is_empty()
            || parsed_origin.password().is_some()
            || (parsed_origin.path() != "/" && !parsed_origin.path().is_empty())
            || parsed_origin.query().is_some()
            || parsed_origin.fragment().is_some()
        {
            return Err(auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Malformed Origin header on cookie-authenticated request",
            ));
        }
        let origin_host_port = match (parsed_origin.host_str(), parsed_origin.port()) {
            (Some(h), Some(p)) => format!("{}:{}", h, p),
            (Some(h), None) => h.to_string(),
            _ => String::new(),
        };
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        let matches_host = host.is_some_and(|h| {
            if is_https && parsed_origin.scheme() != "https" {
                return false;
            }
            if let Ok(host_url) = reqwest::Url::parse(&format!("{}://{}", parsed_origin.scheme(), h))
            {
                host_url.host_str().is_some_and(|hh| {
                    parsed_origin
                        .host_str()
                        .is_some_and(|oh| oh.eq_ignore_ascii_case(hh))
                }) && host_url.port_or_known_default() == parsed_origin.port_or_known_default()
            } else {
                !origin_host_port.is_empty() && origin_host_port.eq_ignore_ascii_case(h)
            }
        });
        let matches_cors = state
            .runtime_config
            .boot_defaults()
            .cors_allowed_origins
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(origin_trimmed));
        if !matches_host && !matches_cors {
            return Err(auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Origin mismatch on cookie-authenticated request",
            ));
        }
        has_same_origin_proof = true;
    }
    if !has_same_origin_proof {
        return Err(auth_fail(
            state,
            StatusCode::FORBIDDEN,
            "Forbidden: Missing Origin or Sec-Fetch-Site header on cookie-authenticated request",
        ));
    }
    Ok(())
}

/// Protects control-plane endpoints (`/api/*`, `/v1/corpus`).
/// Requires `FIREWALL_ADMIN_KEY` (Bearer or signed `pf_admin_session` cookie) when auth is enabled.
pub async fn admin_auth_middleware(
    State(state): State<AuthState>,
    req: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let auth_kind = is_admin_authorized(&state, req.headers())?;
    if auth_kind == AdminAuthKind::Cookie {
        let peer_ip = req.extensions().get::<PeerIp>().and_then(|p| p.0);
        let is_https = state.runtime_config.boot_defaults().cookie_secure
            || state.ingress.request_is_https(peer_ip, req.headers());
        verify_cookie_csrf(&state, req.method(), req.headers(), is_https)?;
    }
    Ok(next.run(req).await)
}

pub async fn session_status_handler(
    State(state): State<AuthState>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let boot = state.runtime_config.boot_defaults();
    let auth_required = boot.firewall_api_key.is_some() || boot.firewall_admin_key.is_some();
    let admin_configured = boot.firewall_admin_key.is_some();
    let authenticated = if !auth_required {
        true
    } else if let Some(expected_admin) = boot.firewall_admin_key.as_deref() {
        has_valid_admin_cookie(&state, &headers)
            || extract_bearer_token(&headers)
                .is_some_and(|tok| constant_time_eq(tok, expected_admin))
    } else {
        false
    };

    Json(json!({
        "auth_required": auth_required,
        "authenticated": authenticated,
        "admin_configured": admin_configured,
    }))
}

#[derive(Debug, Deserialize)]
pub struct LoginPayload {
    pub admin_key: String,
}

pub async fn login_handler(
    State(state): State<AuthState>,
    peer_ip: Option<Extension<PeerIp>>,
    headers: HeaderMap,
    Json(payload): Json<LoginPayload>,
) -> Response {
    let boot = state.runtime_config.boot_defaults();
    let auth_required = boot.firewall_api_key.is_some() || boot.firewall_admin_key.is_some();
    if !auth_required {
        return (
            StatusCode::OK,
            Json(json!({ "authenticated": true, "auth_required": false })),
        )
            .into_response();
    }

    let Some(expected_admin) = boot.firewall_admin_key.as_deref() else {
        return auth_fail(
            &state,
            StatusCode::FORBIDDEN,
            "Admin login is disabled because FIREWALL_ADMIN_KEY is not configured",
        )
        .into_response();
    };

    if !constant_time_eq(payload.admin_key.trim(), expected_admin) {
        return auth_fail(&state, StatusCode::UNAUTHORIZED, "Invalid admin key").into_response();
    }

    let is_https = state
        .ingress
        .request_is_https(peer_ip.and_then(|e| e.0.0), &headers);
    let cookie_header = match state.session_signer.build_session_cookie(is_https) {
        Ok(c) => c,
        Err(_) => {
            return auth_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to generate session token",
            )
            .into_response();
        }
    };
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie_header)],
        Json(json!({ "authenticated": true, "auth_required": true })),
    )
        .into_response()
}

pub async fn logout_handler(
    State(state): State<AuthState>,
    peer_ip: Option<Extension<PeerIp>>,
    headers: HeaderMap,
) -> Response {
    let peer_ip_val = peer_ip.and_then(|e| e.0.0);
    let is_https_for_csrf = state.runtime_config.boot_defaults().cookie_secure
        || state.ingress.request_is_https(peer_ip_val, &headers);
    if let Err(err) = verify_cookie_csrf(
        &state,
        &axum::http::Method::POST,
        &headers,
        is_https_for_csrf,
    ) {
        return err.into_response();
    }
    if let Some(token) = extract_cookie_value(&headers, ADMIN_SESSION_COOKIE) {
        state.session_signer.revoke_token(&token);
    }
    let is_https = state.ingress.request_is_https(peer_ip_val, &headers);
    let clear_header = state.session_signer.build_clear_cookie(is_https);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, clear_header)],
        Json(json!({ "authenticated": false })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use axum::{Router, body::Body, routing::post};
    use tower::ServiceExt;

    fn test_auth_state(cookie_secure: bool) -> AuthState {
        let cfg = Config {
            database_path: ":memory:".to_string(),
            firewall_api_key: Some("dp-secret".to_string()),
            firewall_admin_key: Some("admin-secret".to_string()),
            cookie_secure,
            ..Config::default()
        };
        let runtime_config = Arc::new(RuntimeConfigStore::try_from_config(cfg.clone()).unwrap());
        let db = Database::new(":memory:").unwrap();
        AuthState {
            ingress: Arc::new(IngressTrust::new(&cfg.trusted_proxies)),
            runtime_config,
            session_signer: Arc::new(SessionSigner::new(None, 3600, cookie_secure)),
            db,
            telemetry: Arc::new(Telemetry::new()),
        }
    }

    #[tokio::test]
    async fn test_data_plane_auth_prefers_bearer_over_ambient_cookie() {
        let auth_state = test_auth_state(false);
        let session_cookie = auth_state.session_signer.build_session_cookie(false).unwrap();
        let cookie_pair = session_cookie.split(';').next().unwrap().to_string();

        let app = Router::new()
            .route(
                "/v1/check",
                post(|Extension(caller): Extension<CallerAuth>| async move {
                    Json(json!({ "is_admin": caller.is_admin, "auth_enabled": caller.auth_enabled }))
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                auth_state,
                data_plane_auth_middleware,
            ));

        // 1. Valid admin Bearer + ambient cookie without Origin/Sec-Fetch-Site succeeds (no CSRF 403)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/check")
                    .header(header::AUTHORIZATION, "Bearer admin-secret")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["is_admin"], true);

        // 2. Valid data-plane Bearer + ambient admin cookie stays non-admin
        let dp_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/check")
                    .header(header::AUTHORIZATION, "Bearer dp-secret")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dp_resp.status(), StatusCode::OK);
        let dp_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dp_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dp_body["is_admin"], false);
    }

    #[test]
    fn test_verify_cookie_csrf_rejects_http_origin_on_https_request() {
        let auth_state = test_auth_state(true);
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "app.example.com".parse().unwrap());
        headers.insert(header::ORIGIN, "http://app.example.com".parse().unwrap());
        let err = verify_cookie_csrf(&auth_state, &axum::http::Method::POST, &headers, true)
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }
}
