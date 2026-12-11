use crate::api::AppState;
use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_RATE_LIMIT_KEYS: usize = 16_384;

/// Optional verified transport peer IP populated from `ConnectInfo<SocketAddr>` when available.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerIp(pub Option<IpAddr>);

/// Middleware that extracts `ConnectInfo<SocketAddr>` if present (preserving test compatibility with
/// `tower::ServiceExt::oneshot`, where `ConnectInfo` is absent) and stores `PeerIp` in extensions.
pub async fn attach_peer_ip_middleware(mut req: Request, next: Next) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    req.extensions_mut().insert(PeerIp(ip));
    next.run(req).await
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn ip_matches_entry(ip: IpAddr, entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    let ip = normalize_ip(ip);
    if let Some((net_str, prefix_str)) = trimmed.split_once('/') {
        let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
            return false;
        };
        let net_ip = normalize_ip(net_ip);
        match (ip, net_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
            _ => false,
        }
    } else if let Ok(exact_ip) = trimmed.parse::<IpAddr>() {
        ip == normalize_ip(exact_ip)
    } else {
        false
    }
}

/// Return `true` when `peer_ip` matches an entry in `trusted_proxies` (exact IP or CIDR range).
pub fn is_trusted_proxy(peer_ip: Option<IpAddr>, trusted_proxies: &[String]) -> bool {
    let Some(ip) = peer_ip else {
        return false;
    };
    trusted_proxies
        .iter()
        .any(|entry| ip_matches_entry(ip, entry))
}

/// Resolve the client's effective IP address.
/// Only honors `X-Forwarded-For` / `X-Real-Ip` when the direct peer IP is in `trusted_proxies`.
pub fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> Option<IpAddr> {
    if !is_trusted_proxy(peer_ip, trusted_proxies) {
        return peer_ip;
    }

    if let Some(xff_raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let parsed: Vec<IpAddr> = xff_raw
            .split(',')
            .filter_map(|part| part.trim().parse::<IpAddr>().ok())
            .collect();
        // Walk right-to-left skipping known trusted proxy hops to prevent spoofed left-hand headers.
        if let Some(client) = parsed
            .iter()
            .rev()
            .find(|&&ip| !is_trusted_proxy(Some(ip), trusted_proxies))
        {
            return Some(*client);
        }
        if let Some(first) = parsed.first() {
            return Some(*first);
        }
    }

    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.trim().parse::<IpAddr>().ok())
    {
        return Some(real_ip);
    }

    peer_ip
}

/// Normalize an IP address for rate-limit bucketing:
/// maps IPv4-mapped IPv6 to IPv4 and collapses IPv6 addresses to their `/64` prefix.
pub fn rate_limit_key_for_ip(ip: IpAddr) -> String {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

/// Bounded in-memory per-key token bucket rate limiter.
pub struct RateLimiter {
    rps: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
    max_keys: usize,
    deterministic_lru: bool,
}

impl RateLimiter {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self::with_max_keys(rps, burst, MAX_RATE_LIMIT_KEYS)
    }

    pub fn new_strict_lru(rps: f64, burst: f64, max_keys: usize) -> Self {
        Self {
            rps,
            burst,
            buckets: Mutex::new(HashMap::new()),
            max_keys: max_keys.max(1),
            deterministic_lru: true,
        }
    }

    fn with_max_keys(rps: f64, burst: f64, max_keys: usize) -> Self {
        Self {
            rps,
            burst,
            buckets: Mutex::new(HashMap::new()),
            max_keys: max_keys.max(1),
            deterministic_lru: false,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.rps > 0.0 && self.burst > 0.0
    }

    /// Consume 1 token for `key`. Returns `Ok(())` or `Err(retry_after_secs)` when throttled.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        if !self.is_enabled() {
            return Ok(());
        }

        let now = Instant::now();
        let mut guard = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if !guard.contains_key(key) && guard.len() >= self.max_keys {
            let refill_window_secs = (self.burst / self.rps).ceil().max(60.0);
            let stale_cutoff = Duration::from_secs_f64((2.0 * refill_window_secs).max(60.0));
            if self.deterministic_lru {
                guard.retain(|_, b| now.saturating_duration_since(b.last_seen) <= stale_cutoff);
                if guard.len() >= self.max_keys {
                    // Prefer evicting non-throttled (or oldest) buckets so attackers cannot evict active lockouts
                    let victim = guard
                        .iter()
                        .filter(|(_, b)| b.tokens >= 1.0)
                        .min_by_key(|(_, b)| b.last_seen)
                        .or_else(|| guard.iter().min_by_key(|(_, b)| b.last_seen))
                        .map(|(k, _)| k.clone());
                    if let Some(k) = victim {
                        guard.remove(&k);
                    }
                }
            } else {
                // Bounded O(1)-capped eviction: inspect up to 64 entries and remove stale or oldest
                let sample_keys: Vec<(String, Instant)> = guard
                    .iter()
                    .take(64)
                    .map(|(k, b)| (k.clone(), b.last_seen))
                    .collect();
                let mut removed = false;
                for (k, last_seen) in &sample_keys {
                    if now.saturating_duration_since(*last_seen) > stale_cutoff {
                        guard.remove(k);
                        removed = true;
                    }
                }
                if !removed
                    && let Some((oldest_key, _)) = sample_keys.iter().min_by_key(|(_, ts)| *ts)
                {
                    guard.remove(oldest_key);
                }
            }
        }

        let bucket = guard.entry(key.to_string()).or_insert_with(|| Bucket {
            tokens: self.burst,
            last_refill: now,
            last_seen: now,
        });

        let elapsed = now.saturating_duration_since(bucket.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed * self.rps).min(self.burst);
            bucket.last_refill = now;
        }
        bucket.last_seen = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - bucket.tokens;
            let wait_secs = (deficit / self.rps).ceil().max(1.0) as u64;
            Err(wait_secs)
        }
    }
}

fn client_key_from_request(req: &Request, state: &AppState) -> String {
    let peer_ip = req.extensions().get::<PeerIp>().and_then(|p| p.0);
    resolve_client_ip(peer_ip, req.headers(), &state.config.trusted_proxies)
        .map(rate_limit_key_for_ip)
        .unwrap_or_else(|| "unknown".to_string())
}

fn rate_limited_response(retry_after: u64, message: &str) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after.to_string())],
        Json(json!({ "error": message })),
    )
        .into_response()
}

/// Global per-IP rate limiting middleware (skips `/healthz` and `/readyz`).
pub async fn rate_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path == "/healthz" || path == "/readyz" || !state.rate_limiter.is_enabled() {
        return next.run(req).await;
    }

    let key = client_key_from_request(&req, &state);
    match state.rate_limiter.check(&key) {
        Ok(()) => next.run(req).await,
        Err(retry_after) => {
            state.telemetry.inc_rate_limited();
            rate_limited_response(retry_after, "Rate limit exceeded")
        }
    }
}

/// Tight per-IP rate limiting middleware for admin login brute-force protection.
pub async fn login_rate_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if !state.login_rate_limiter.is_enabled() {
        return next.run(req).await;
    }

    let key = client_key_from_request(&req, &state);
    match state.login_rate_limiter.check(&key) {
        Ok(()) => next.run(req).await,
        Err(retry_after) => {
            state.telemetry.inc_rate_limited();
            rate_limited_response(retry_after, "Too many login attempts; please retry later")
        }
    }
}

struct PermitStream<S> {
    inner: S,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl<S, T, E> futures_util::Stream for PermitStream<S>
where
    S: futures_util::Stream<Item = Result<T, E>> + Unpin,
{
    type Item = Result<T, E>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::pin::Pin::new(&mut self.inner).poll_next(cx)
    }
}

/// In-flight concurrency shedding middleware (skips `/healthz` and `/readyz`).
/// Retains the semaphore permit across the full lifetime of streaming responses.
pub async fn concurrency_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path == "/healthz" || path == "/readyz" {
        return next.run(req).await;
    }

    let Ok(permit) = state.concurrency_limiter.clone().try_acquire_owned() else {
        state.telemetry.inc_concurrency_rejected();
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Server busy: maximum concurrent requests exceeded" })),
        )
            .into_response();
    };

    let resp = next.run(req).await;
    if axum::body::HttpBody::size_hint(resp.body()).exact().is_none() {
        let (parts, body) = resp.into_parts();
        let stream = PermitStream {
            inner: body.into_data_stream(),
            _permit: permit,
        };
        return Response::from_parts(parts, axum::body::Body::from_stream(stream));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_trusted_proxy_ip_and_cidr_matching() {
        let proxies = vec![
            "127.0.0.1".to_string(),
            "10.0.0.0/8".to_string(),
            "fc00::/7".to_string(),
        ];

        assert!(is_trusted_proxy(
            Some("127.0.0.1".parse().unwrap()),
            &proxies
        ));
        assert!(is_trusted_proxy(
            Some("::ffff:127.0.0.1".parse().unwrap()),
            &proxies
        ));
        assert!(is_trusted_proxy(
            Some("10.24.5.9".parse().unwrap()),
            &proxies
        ));
        assert!(is_trusted_proxy(
            Some("fd12:3456::1".parse().unwrap()),
            &proxies
        ));
        assert!(!is_trusted_proxy(
            Some("192.168.1.50".parse().unwrap()),
            &proxies
        ));
        assert!(!is_trusted_proxy(None, &proxies));
    }

    #[test]
    fn test_resolve_client_ip_ignores_untrusted_headers_and_walks_trusted_xff() {
        let proxies = vec!["127.0.0.1".to_string(), "10.0.0.0/8".to_string()];
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.42, 10.2.0.5"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.9"));

        // Untrusted peer must ignore spoofed XFF and X-Real-IP
        let untrusted_peer = Some("198.51.100.77".parse().unwrap());
        assert_eq!(
            resolve_client_ip(untrusted_peer, &headers, &proxies),
            untrusted_peer
        );

        // Trusted peer walks XFF from right to left, stopping at first non-trusted IP
        let trusted_peer = Some("127.0.0.1".parse().unwrap());
        assert_eq!(
            resolve_client_ip(trusted_peer, &headers, &proxies),
            Some("203.0.113.42".parse().unwrap())
        );

        // Falls back to X-Real-IP when XFF is absent
        let mut only_real = HeaderMap::new();
        only_real.insert("x-real-ip", HeaderValue::from_static("198.51.100.9"));
        assert_eq!(
            resolve_client_ip(trusted_peer, &only_real, &proxies),
            Some("198.51.100.9".parse().unwrap())
        );
    }

    #[test]
    fn test_rate_limiter_burst_429_and_bounded_eviction() {
        let limiter = RateLimiter::new(1.0, 2.0);
        assert!(limiter.check("client-a").is_ok());
        assert!(limiter.check("client-a").is_ok());
        let err = limiter.check("client-a").expect_err("3rd burst must 429");
        assert!(err >= 1);

        // Disabled limiter always allows
        let disabled = RateLimiter::new(0.0, 0.0);
        assert!(disabled.check("client-a").is_ok());

        // Bounded key eviction preserves memory cap
        let small = RateLimiter::with_max_keys(10.0, 2.0, 3);
        for k in ["k1", "k2", "k3", "k4", "k5"] {
            let _ = small.check(k);
        }
        let guard = small.buckets.lock().unwrap();
        assert!(guard.len() <= 3, "buckets grew past cap: {}", guard.len());
    }
}
