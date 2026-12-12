use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

/// Returns `true` when `ip` targets loopback, private/RFC1918, link-local/cloud metadata,
/// CGNAT, multicast, broadcast, documentation, or unspecified network ranges.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped_v4);
            }
            if let Some(compat_v4) = v6.to_ipv4() {
                return is_forbidden_ipv4(compat_v4);
            }
            is_forbidden_ipv6(v6)
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local() // 169.254.0.0/16 (includes AWS/GCP/Azure metadata 169.254.169.254)
        || v4.is_multicast() // 224.0.0.0/4
        || v4.is_broadcast() // 255.255.255.255
        || v4.is_unspecified() // 0.0.0.0/8
        || octets[0] == 0 // "this network" 0.0.0.0/8
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // IETF protocol 192.0.0.0/24
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2) // TEST-NET-1 192.0.2.0/24
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)) // Benchmarking 198.18.0.0/15
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100) // TEST-NET-2 198.51.100.0/24
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113) // TEST-NET-3 203.0.113.0/24
        || octets[0] >= 240 // Reserved / future use 240.0.0.0/4
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback() // ::1
        || v6.is_unspecified() // ::
        || v6.is_multicast() // ff00::/8
        || (segs[0] & 0xfe00) == 0xfc00 // Unique local fc00::/7
        || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfec0 // Deprecated site-local fec0::/10
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // Documentation 2001:db8::/32
        || segs[0] == 0x2002 // 6to4 transition 2002::/16
        || (segs[0] == 0x2001 && segs[1] == 0x0000) // Teredo tunneling 2001::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0) // Benchmarking 2001:2::/48
        || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010) // ORCHID 2001:10::/28
        || (segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020) // ORCHIDv2 2001:20::/28
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // Discard-Only 100::/64
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0 && segs[3] == 0) // NAT64 64:ff9b::/96
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001) // Local-use NAT64 64:ff9b:1::/48
}

/// Checks if `host` matches an explicit entry in `allowed_hosts` (exact host or `.suffix` match).
pub fn host_is_allowlisted(host: &str, allowed_hosts: &[String]) -> bool {
    let normalized_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if normalized_host.is_empty() {
        return false;
    }
    let parsed_host_ip = normalized_host
        .parse::<IpAddr>()
        .ok()
        .map(crate::ingress::normalize_ip);

    allowed_hosts.iter().any(|entry| {
        let pat = entry
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if pat.is_empty() {
            return false;
        }
        if let Some(suffix) = pat.strip_prefix('.') {
            normalized_host == suffix || normalized_host.ends_with(&format!(".{}", suffix))
        } else if let (Some(h_ip), Ok(p_ip)) = (parsed_host_ip, pat.parse::<IpAddr>()) {
            h_ip == crate::ingress::normalize_ip(p_ip)
        } else {
            normalized_host == pat
        }
    })
}

/// Validates an outbound upstream URL against SSRF rules before saving or connecting.
/// Allows private/loopback hosts only when explicitly listed in `allowed_hosts`.
pub async fn validate_upstream_url(
    raw_url: &str,
    allowed_hosts: &[String],
) -> Result<reqwest::Url, String> {
    validate_egress_url(raw_url, allowed_hosts, "upstream_llm_url").await
}

/// Validates an outbound egress URL with a caller-supplied label for diagnostics.
pub async fn validate_egress_url(
    raw_url: &str,
    allowed_hosts: &[String],
    label: &str,
) -> Result<reqwest::Url, String> {
    let trimmed = raw_url.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("Invalid {} URL: {}", label, e))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("{} must use http:// or https://", label));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{} must not contain embedded credentials", label));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!("{} must not contain query parameters or fragments", label));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| format!("{} must include a valid host", label))?;

    if host_is_allowlisted(raw_host, allowed_hosts) {
        return Ok(parsed);
    }

    let host_no_brackets = raw_host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_no_brackets.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(format!(
                "Upstream host '{}' targets a restricted private/loopback/metadata IP; add it to UPSTREAM_ALLOWED_HOSTS if intentional",
                raw_host
            ));
        }
        return Ok(parsed);
    }

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| format!("{} missing valid port", label))?;
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host_no_brackets, port))
        .await
        .map_err(|e| format!("Failed resolving upstream host '{}': {}", raw_host, e))?
        .collect();

    if addrs.is_empty() {
        return Err(format!("Upstream host '{}' resolved to no IP addresses", raw_host));
    }

    for addr in addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(format!(
                "Upstream host '{}' resolved to restricted IP '{}'; add it to UPSTREAM_ALLOWED_HOSTS if intentional",
                raw_host,
                addr.ip()
            ));
        }
    }

    Ok(parsed)
}

/// DNS resolver for `reqwest::Client` that enforces SSRF IP checks at connect time
/// (preventing DNS rebinding / TOCTOU between `validate_upstream_url` and TCP connect).
#[derive(Debug, Clone)]
pub struct SsrfSafeDnsResolver {
    allowed_hosts: Vec<String>,
}

impl SsrfSafeDnsResolver {
    pub fn new(allowed_hosts: Vec<String>) -> Self {
        Self { allowed_hosts }
    }
}

impl reqwest::dns::Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allowed_hosts = self.allowed_hosts.clone();
        Box::pin(async move {
            let allowlisted = host_is_allowlisted(&host, &allowed_hosts);
            let host_no_brackets = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = host_no_brackets.parse::<IpAddr>() {
                if !allowlisted && is_forbidden_ip(ip) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("SSRF blocked forbidden IP '{}'", ip),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: Vec<SocketAddr> = vec![SocketAddr::new(ip, 0)];
                let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                return Ok(iter);
            }

            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host_no_brackets, 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();

            if !allowlisted && let Some(bad) = resolved.iter().find(|a| is_forbidden_ip(a.ip())) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "SSRF blocked DNS rebinding for '{}' to forbidden IP '{}'",
                        host,
                        bad.ip()
                    ),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            let iter: reqwest::dns::Addrs = Box::new(resolved.into_iter());
            Ok(iter)
        })
    }
}

/// Builds a `reqwest::Client` with redirects disabled and `SsrfSafeDnsResolver` pinned.
pub fn build_ssrf_safe_client(
    allowed_hosts: &[String],
    connect_timeout: std::time::Duration,
    pool_max_idle_per_host: usize,
) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .pool_idle_timeout(std::time::Duration::from_secs(60))
        .pool_max_idle_per_host(pool_max_idle_per_host)
        .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(allowed_hosts.to_vec())))
        .build()
        .expect("valid SSRF-safe HTTP client")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ssrf_blocks_metadata_loopback_private_and_creds() {
        let empty: Vec<String> = Vec::new();
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:11434",
            "http://localhost:11434",
            "http://10.0.0.5:8000",
            "http://172.16.10.2/v1",
            "http://192.168.1.10/v1",
            "http://[::1]:11434",
            "http://[::ffff:127.0.0.1]:8080",
            "http://[fe80::1]/",
            "http://user:pass@93.184.216.34/v1",
            "ftp://93.184.216.34/file",
        ] {
            assert!(
                validate_upstream_url(bad, &empty).await.is_err(),
                "Expected SSRF validator to block '{}'",
                bad
            );
        }
    }

    #[tokio::test]
    async fn test_ssrf_allows_explicit_allowlisted_local_hosts_and_public_ips() {
        let allow = vec![
            "127.0.0.1".to_string(),
            "host.docker.internal".to_string(),
            ".corp.internal".to_string(),
        ];
        assert!(validate_upstream_url("http://127.0.0.1:11434", &allow).await.is_ok());
        assert!(validate_upstream_url("http://host.docker.internal:11434", &allow).await.is_ok());
        assert!(validate_upstream_url("https://llm.corp.internal/v1", &allow).await.is_ok());
        assert!(validate_upstream_url("https://93.184.216.34/v1", &[]).await.is_ok());
        assert!(host_is_allowlisted(
            "0:0:0:0:0:0:0:1",
            &["::1".to_string()]
        ));
        assert!(host_is_allowlisted(
            "::ffff:127.0.0.1",
            &["127.0.0.1".to_string()]
        ));
    }
}
