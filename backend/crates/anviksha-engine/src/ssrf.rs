//! Outbound endpoint scheme and SSRF validation policy.
//!
//! Mitigates requests targeting loopback, RFC 1918 private, link-local/metadata,
//! and internal hostnames unless explicitly permitted for a controlled deployment.
//!
//! Honest limitation: Pre-flight DNS validation cannot eliminate TOCTOU DNS rebinding
//! between validation and a downstream HTTP client's own socket connection without
//! socket-level IP pinning, and when an outbound proxy is configured, hostname
//! resolution occurs on the proxy side.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anviksha_connectors::SearchInput;

use crate::error::{EngineError, EngineResult};

/// Policy governing outbound target URLs and IP addresses accepted by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundNetworkPolicy {
    pub require_https: bool,
    pub allow_private_or_loopback: bool,
    pub resolve_dns_for_hostnames: bool,
}

impl OutboundNetworkPolicy {
    /// Strict production default: requires HTTPS and blocks private/loopback/metadata targets.
    pub const fn public_internet_strict() -> Self {
        Self {
            require_https: true,
            allow_private_or_loopback: false,
            resolve_dns_for_hostnames: true,
        }
    }

    /// Standard public policy allowing both HTTP and HTTPS public targets while blocking private/loopback IPs.
    pub const fn public_internet_standard() -> Self {
        Self {
            require_https: false,
            allow_private_or_loopback: false,
            resolve_dns_for_hostnames: false,
        }
    }

    /// Controlled lab/test override allowing local/private endpoints when explicitly authorized.
    pub const fn controlled_deployment_allow_private() -> Self {
        Self {
            require_https: false,
            allow_private_or_loopback: true,
            resolve_dns_for_hostnames: false,
        }
    }
}

impl Default for OutboundNetworkPolicy {
    fn default() -> Self {
        Self::public_internet_standard()
    }
}

/// Validates any URL or IP address inside a `SearchInput` against `policy`.
pub async fn validate_search_input_network_policy(
    input: &SearchInput,
    policy: OutboundNetworkPolicy,
    allow_private_override: bool,
) -> EngineResult<()> {
    let effective_policy = OutboundNetworkPolicy {
        allow_private_or_loopback: policy.allow_private_or_loopback && allow_private_override,
        ..policy
    };

    match input {
        SearchInput::ProfileUrl(url) | SearchInput::PostUrl(url) => {
            validate_url_target(url, effective_policy).await
        }
        SearchInput::IpAddress(ip) => {
            if !effective_policy.allow_private_or_loopback && is_non_public_ip(*ip) {
                return Err(EngineError::NetworkPolicyBlocked {
                    reason: "target IP address is loopback, private, link-local, or non-routable",
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validates an HTTP/HTTPS endpoint URL against scheme, literal IP, internal hostname,
/// and optional pre-flight DNS checks.
pub async fn validate_url_target(url: &str, policy: OutboundNetworkPolicy) -> EngineResult<()> {
    let trimmed = url.trim();
    let (scheme, after_scheme) =
        trimmed
            .split_once("://")
            .ok_or(EngineError::NetworkPolicyBlocked {
                reason: "endpoint URL missing scheme",
            })?;

    let scheme_lower = scheme.to_ascii_lowercase();
    if policy.require_https && scheme_lower != "https" {
        return Err(EngineError::NetworkPolicyBlocked {
            reason: "HTTPS is required by active outbound network policy",
        });
    }
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(EngineError::NetworkPolicyBlocked {
            reason: "only http:// and https:// endpoint schemes are permitted",
        });
    }

    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if authority.is_empty()
        || authority.contains('\\')
        || authority.chars().any(char::is_whitespace)
    {
        return Err(EngineError::NetworkPolicyBlocked {
            reason: "endpoint authority is malformed",
        });
    }

    // Strip userinfo (`user:pass@host`) safely using `rsplit_once` so `@` tricks cannot bypass host checks.
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);

    let (host, port_opt) = extract_host_and_port(host_port)?;
    let default_port = if scheme_lower == "https" { 443 } else { 80 };
    let port = port_opt.unwrap_or(default_port);

    if policy.allow_private_or_loopback {
        return Ok(());
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(EngineError::NetworkPolicyBlocked {
                reason: "literal IP target is loopback, private, link-local, or non-routable",
            });
        }
        return Ok(());
    }

    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if is_internal_hostname(&host_lower) {
        return Err(EngineError::NetworkPolicyBlocked {
            reason: "internal or localhost hostname is blocked by outbound network policy",
        });
    }

    if policy.resolve_dns_for_hostnames {
        let lookup_target = format!("{host_lower}:{port}");
        let addrs = tokio::net::lookup_host(&lookup_target).await.map_err(|_| {
            EngineError::NetworkPolicyBlocked {
                reason: "pre-flight DNS resolution failed for target host",
            }
        })?;

        let mut resolved_any = false;
        for sock in addrs {
            resolved_any = true;
            if is_non_public_ip(sock.ip()) {
                return Err(EngineError::NetworkPolicyBlocked {
                    reason: "target hostname resolved to a private, loopback, or link-local IP",
                });
            }
        }
        if !resolved_any {
            return Err(EngineError::NetworkPolicyBlocked {
                reason: "target hostname resolved to zero IP addresses",
            });
        }
    }

    Ok(())
}

fn extract_host_and_port(host_port: &str) -> EngineResult<(&str, Option<u16>)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (ipv6, after) = rest
            .split_once(']')
            .ok_or(EngineError::NetworkPolicyBlocked {
                reason: "unclosed IPv6 bracket in URL host",
            })?;
        if ipv6.is_empty() {
            return Err(EngineError::NetworkPolicyBlocked {
                reason: "empty IPv6 host",
            });
        }
        if after.is_empty() {
            return Ok((ipv6, None));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or(EngineError::NetworkPolicyBlocked {
                reason: "invalid suffix after IPv6 host",
            })?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| EngineError::NetworkPolicyBlocked {
                reason: "invalid port number",
            })?;
        return Ok((ipv6, Some(port)));
    }

    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if host.is_empty() {
            return Err(EngineError::NetworkPolicyBlocked {
                reason: "empty host in URL",
            });
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| EngineError::NetworkPolicyBlocked {
                reason: "invalid port number",
            })?;
        Ok((host, Some(port)))
    } else {
        if host_port.is_empty() {
            return Err(EngineError::NetworkPolicyBlocked {
                reason: "empty host in URL",
            });
        }
        Ok((host_port, None))
    }
}

fn is_internal_hostname(host_lower: &str) -> bool {
    host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || !host_lower.contains('.')
}

/// Returns true for loopback, RFC1918 private, link-local, CGNAT, ULA, unspecified,
/// multicast, broadcast, and IPv4-mapped non-public IPv6 addresses.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (Carrier-Grade NAT / shared address space)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (reserved future use)
        || o[0] >= 240
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped_v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique Local Addresses fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local unicast fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}
