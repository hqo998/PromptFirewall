use crate::api::AppState;
use crate::rate_limit::{PeerIp, is_trusted_proxy};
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

fn has_valid_admin_cookie(state: &AppState, headers: &HeaderMap) -> bool {
    extract_cookie_value(headers, ADMIN_SESSION_COOKIE)
        .is_some_and(|tok| state.session_signer.verify_token(&tok))
}

pub(crate) fn request_is_https(
    peer_ip: Option<std::net::IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> bool {
    is_trusted_proxy(peer_ip, trusted_proxies)
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

fn auth_err(status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(json!({ "error": msg })))
}

fn auth_fail(state: &AppState, status: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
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
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AdminAuthKind, (StatusCode, Json<serde_json::Value>)> {
    let api_key = state.config.firewall_api_key.as_deref();
    let admin_key = state.config.firewall_admin_key.as_deref();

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
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let api_key = state.config.firewall_api_key.as_deref();
    let admin_key = state.config.firewall_admin_key.as_deref();

    if api_key.is_none() && admin_key.is_none() {
        req.extensions_mut().insert(CallerAuth {
            is_admin: true,
            auth_enabled: false,
        });
        return Ok(next.run(req).await);
    }

    let headers = req.headers();
    let method = req.method().clone();
    if admin_key.is_some() && has_valid_admin_cookie(&state, headers) {
        verify_cookie_csrf(&state, &method, headers)?;
        req.extensions_mut().insert(CallerAuth {
            is_admin: true,
            auth_enabled: true,
        });
        return Ok(next.run(req).await);
    }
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

    Err(auth_fail(
        &state,
        StatusCode::UNAUTHORIZED,
        "Unauthorized: Missing or invalid API key",
    ))
}

/// Enforce monotonic security posture on data-plane requests when auth is enabled.
/// Non-admin callers cannot select `guards_off`, set `skip_judge=true`, or weaken DLP below
/// the active profile.
pub async fn enforce_data_plane_overrides(
    state: &AppState,
    caller: CallerAuth,
    requested_profile: Option<&str>,
    requested_dlp: Option<crate::models::DlpMode>,
    skip_judge: bool,
) -> Result<Option<crate::models::DlpMode>, (StatusCode, Json<serde_json::Value>)> {
    if !caller.auth_enabled || caller.is_admin || state.config.allow_data_plane_profile_override {
        return Ok(requested_dlp);
    }

    if skip_judge {
        return Err(auth_fail(
            state,
            StatusCode::FORBIDDEN,
            "Forbidden: Non-admin callers cannot set skip_judge=true",
        ));
    }

    if let Some(prof_name) = requested_profile {
        let norm = prof_name.trim().to_ascii_lowercase();
        if norm == "guards_off" || norm == "profile-guards-off" {
            return Err(auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Non-admin callers cannot select guards_off profile",
            ));
        }
    }

    let db = state.db.clone();
    let req_prof = requested_profile.map(str::to_string);
    let (active_prof, resolved_prof) = tokio::task::spawn_blocking(move || {
        let active = db
            .get_active_profile()
            .unwrap_or_else(|_| crate::models::RiskProfile::default_preset());
        let resolved = req_prof
            .as_deref()
            .and_then(|p| db.get_profile(p).ok().flatten())
            .unwrap_or_else(|| active.clone());
        (active, resolved)
    })
    .await
    .map_err(|_| auth_err(StatusCode::INTERNAL_SERVER_ERROR, "Profile lookup failed"))?;

    if resolved_prof.is_guards_off() {
        return Err(auth_fail(
            state,
            StatusCode::FORBIDDEN,
            "Forbidden: Non-admin callers cannot select a guards_off profile",
        ));
    }

    let floor_dlp = active_prof.dlp_mode.max_strictness(resolved_prof.dlp_mode);
    if let Some(req_dlp) = requested_dlp {
        if req_dlp.rank() < floor_dlp.rank() {
            return Err(auth_fail(
                state,
                StatusCode::FORBIDDEN,
                "Forbidden: Non-admin callers cannot weaken DLP mode below active profile",
            ));
        }
        return Ok(Some(req_dlp));
    }

    if resolved_prof.dlp_mode.rank() < active_prof.dlp_mode.rank() {
        return Ok(Some(active_prof.dlp_mode));
    }

    Ok(None)
}

fn verify_cookie_csrf(
    state: &AppState,
    method: &axum::http::Method,
    headers: &HeaderMap,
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
            .config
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
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let auth_kind = is_admin_authorized(&state, req.headers())?;
    if auth_kind == AdminAuthKind::Cookie {
        verify_cookie_csrf(&state, req.method(), req.headers())?;
    }
    Ok(next.run(req).await)
}

pub async fn session_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let auth_required =
        state.config.firewall_api_key.is_some() || state.config.firewall_admin_key.is_some();
    let admin_configured = state.config.firewall_admin_key.is_some();
    let authenticated = if !auth_required {
        true
    } else if let Some(expected_admin) = state.config.firewall_admin_key.as_deref() {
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
    State(state): State<AppState>,
    peer_ip: Option<Extension<PeerIp>>,
    headers: HeaderMap,
    Json(payload): Json<LoginPayload>,
) -> Response {
    let auth_required =
        state.config.firewall_api_key.is_some() || state.config.firewall_admin_key.is_some();
    if !auth_required {
        return (
            StatusCode::OK,
            Json(json!({ "authenticated": true, "auth_required": false })),
        )
            .into_response();
    }

    let Some(expected_admin) = state.config.firewall_admin_key.as_deref() else {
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

    let is_https = request_is_https(
        peer_ip.and_then(|e| e.0.0),
        &headers,
        &state.config.trusted_proxies,
    );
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
    State(state): State<AppState>,
    peer_ip: Option<Extension<PeerIp>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_cookie_csrf(&state, &axum::http::Method::POST, &headers) {
        return err.into_response();
    }
    if let Some(token) = extract_cookie_value(&headers, ADMIN_SESSION_COOKIE) {
        state.session_signer.revoke_token(&token);
    }
    let is_https = request_is_https(
        peer_ip.and_then(|e| e.0.0),
        &headers,
        &state.config.trusted_proxies,
    );
    let clear_header = state.session_signer.build_clear_cookie(is_https);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, clear_header)],
        Json(json!({ "authenticated": false })),
    )
        .into_response()
}
