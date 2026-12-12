use axum::{
    extract::{ConnectInfo, Request},
    http::HeaderMap,
    middleware::Next,
    response::Response,
};
use std::net::{IpAddr, SocketAddr};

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

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TrustedProxyRule {
    Exact(IpAddr),
    V4Cidr { net: u32, mask: u32 },
    V6Cidr { net: u128, mask: u128 },
}

impl TrustedProxyRule {
    fn parse(entry: &str) -> Option<Self> {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((net_str, prefix_str)) = trimmed.split_once('/') {
            let net_ip = normalize_ip(net_str.trim().parse::<IpAddr>().ok()?);
            let prefix = prefix_str.trim().parse::<u8>().ok()?;
            match net_ip {
                IpAddr::V4(b) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    Some(Self::V4Cidr {
                        net: u32::from(b) & mask,
                        mask,
                    })
                }
                IpAddr::V6(b) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    Some(Self::V6Cidr {
                        net: u128::from(b) & mask,
                        mask,
                    })
                }
                _ => None,
            }
        } else {
            let exact = normalize_ip(trimmed.parse::<IpAddr>().ok()?);
            Some(Self::Exact(exact))
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        match (self, ip) {
            (Self::Exact(expected), actual) => *expected == actual,
            (Self::V4Cidr { net, mask }, IpAddr::V4(a)) => (u32::from(a) & *mask) == *net,
            (Self::V6Cidr { net, mask }, IpAddr::V6(a)) => (u128::from(a) & *mask) == *net,
            _ => false,
        }
    }
}

/// Pre-parsed trusted-proxy rules and client-IP / HTTPS ingress policy.
#[derive(Clone, Debug, Default)]
pub struct IngressTrust {
    rules: Vec<TrustedProxyRule>,
}

impl IngressTrust {
    pub fn new(trusted_proxies: &[String]) -> Self {
        let rules = trusted_proxies
            .iter()
            .filter_map(|entry| TrustedProxyRule::parse(entry))
            .collect();
        Self { rules }
    }

    pub fn is_trusted_proxy(&self, peer_ip: Option<IpAddr>) -> bool {
        let Some(ip) = peer_ip else {
            return false;
        };
        self.rules.iter().any(|rule| rule.matches(ip))
    }

    /// Resolve the client's effective IP address.
    /// Only honors `X-Forwarded-For` / `X-Real-Ip` when the direct peer IP is in `trusted_proxies`.
    pub fn resolve_client_ip(&self, peer_ip: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
        if !self.is_trusted_proxy(peer_ip) {
            return peer_ip;
        }

        let mut parsed: Vec<IpAddr> = Vec::new();
        for header_val in headers.get_all("x-forwarded-for") {
            if let Ok(raw) = header_val.to_str() {
                for part in raw.split(',') {
                    if let Ok(ip) = part.trim().parse::<IpAddr>() {
                        parsed.push(ip);
                    }
                }
            }
        }
        if !parsed.is_empty() {
            // Walk right-to-left skipping known trusted proxy hops to prevent spoofed left-hand headers.
            if let Some(client) = parsed
                .iter()
                .rev()
                .find(|&&ip| !self.is_trusted_proxy(Some(ip)))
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

    /// Determine whether the request arrived over HTTPS (via a trusted proxy's `X-Forwarded-Proto`).
    pub fn request_is_https(&self, peer_ip: Option<IpAddr>, headers: &HeaderMap) -> bool {
        if !self.is_trusted_proxy(peer_ip) {
            return false;
        }
        let mut last_proto: Option<&str> = None;
        for header_val in headers.get_all("x-forwarded-proto") {
            if let Ok(raw) = header_val.to_str() {
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        last_proto = Some(trimmed);
                    }
                }
            }
        }
        last_proto.is_some_and(|v| v.eq_ignore_ascii_case("https"))
    }
}

/// Return `true` when `peer_ip` matches an entry in `trusted_proxies` (exact IP or CIDR range).
pub fn is_trusted_proxy(peer_ip: Option<IpAddr>, trusted_proxies: &[String]) -> bool {
    IngressTrust::new(trusted_proxies).is_trusted_proxy(peer_ip)
}

/// Resolve the client's effective IP address.
/// Only honors `X-Forwarded-For` / `X-Real-Ip` when the direct peer IP is in `trusted_proxies`.
pub fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> Option<IpAddr> {
    IngressTrust::new(trusted_proxies).resolve_client_ip(peer_ip, headers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_multi_header_xff_spoofing_uses_rightmost_untrusted_ip() {
        let trust = IngressTrust::new(&["10.0.0.0/8".to_string()]);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.42"));
        let resolved = trust.resolve_client_ip(Some("10.1.2.3".parse().unwrap()), &headers);
        assert_eq!(resolved, Some("198.51.100.42".parse().unwrap()));
    }

    #[test]
    fn test_multi_header_xfp_spoofing_uses_rightmost_proto() {
        let trust = IngressTrust::new(&["10.0.0.0/8".to_string()]);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-proto", HeaderValue::from_static("https"));
        headers.append("x-forwarded-proto", HeaderValue::from_static("http"));
        assert!(!trust.request_is_https(Some("10.1.2.3".parse().unwrap()), &headers));
    }
}
