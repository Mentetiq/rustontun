//! Routing rules: which destinations go direct, through the tunnel, or get blocked.

use crate::model::split_host_port;
use crate::net::{is_private_ip, TargetAddr};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RouteMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl std::str::FromStr for RouteMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "rule" | "rules" => Ok(RouteMode::Rule),
            "global" | "proxy" => Ok(RouteMode::Global),
            "direct" => Ok(RouteMode::Direct),
            other => Err(format!("unknown mode “{other}” (rule|global|direct)")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Action {
    Direct,
    Proxy,
    Block,
}

impl std::str::FromStr for Action {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "DIRECT" | "D" => Ok(Action::Direct),
            "PROXY" | "P" => Ok(Action::Proxy),
            "BLOCK" | "REJECT" | "B" => Ok(Action::Block),
            other => Err(format!("unknown action “{other}” (DIRECT|PROXY|BLOCK)")),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Matcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr(IpNet),
    Port(u16),
    MatchAll,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rule {
    #[serde(skip)]
    pub raw: String,
    pub matcher: Matcher,
    pub action: Action,
}

impl Rule {
    pub fn parse(line: &str) -> Result<Rule, String> {
        let raw = line.trim().to_string();
        if raw.is_empty() || raw.starts_with('#') {
            return Err("empty rule".into());
        }
        let parts: Vec<&str> = raw.split(',').map(|p| p.trim()).collect();
        let kind = parts[0].to_ascii_uppercase();
        if kind == "MATCH" || kind == "FINAL" {
            let action_str = parts
                .get(1)
                .ok_or_else(|| format!("rule “{raw}”: missing action"))?;
            let action: Action = action_str.parse()?;
            return Ok(Rule {
                raw,
                matcher: Matcher::MatchAll,
                action,
            });
        }
        if parts.len() < 3 {
            return Err(format!("rule “{raw}”: expected TYPE,VALUE,ACTION"));
        }
        let value = parts[1];
        let action: Action = parts[2].parse()?;
        let matcher = match kind.as_str() {
            "DOMAIN" => Matcher::Domain(value.to_ascii_lowercase()),
            "DOMAIN-SUFFIX" => {
                Matcher::DomainSuffix(value.trim_start_matches('.').to_ascii_lowercase())
            }
            "DOMAIN-KEYWORD" => Matcher::DomainKeyword(value.to_ascii_lowercase()),
            "IP-CIDR" | "IP-CIDR6" => {
                let net: IpNet = value
                    .parse()
                    .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| format!("rule “{raw}”: invalid CIDR “{value}”"))?;
                Matcher::IpCidr(net)
            }
            "DST-PORT" => Matcher::Port(
                value
                    .parse()
                    .map_err(|_| format!("rule “{raw}”: invalid port “{value}”"))?,
            ),
            other => return Err(format!("rule “{raw}”: unknown type “{other}”")),
        };
        Ok(Rule {
            raw,
            matcher,
            action,
        })
    }

    pub fn matches(&self, target: &TargetAddr) -> bool {
        let host = target.host.trim_end_matches('.').to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok();
        match &self.matcher {
            Matcher::Domain(d) => &host == d,
            Matcher::DomainSuffix(s) => host == *s || host.ends_with(&format!(".{s}")),
            Matcher::DomainKeyword(k) => host.contains(k.as_str()),
            Matcher::IpCidr(net) => ip.map(|ip| net.contains(&ip)).unwrap_or(false),
            Matcher::Port(p) => target.port == *p,
            Matcher::MatchAll => true,
        }
    }
}

pub fn parse_rules(lines: &[String]) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        out.push(Rule::parse(line)?);
    }
    Ok(out)
}

/// Decide what to do with a connection to `target`.
pub fn decide(mode: RouteMode, rules: &[Rule], target: &TargetAddr) -> Action {
    decide_opts(mode, rules, target, true)
}

/// Like [`decide`], with an explicit switch for the built-in "private and
/// localhost destinations go direct" behaviour in rules mode.
pub fn decide_opts(
    mode: RouteMode,
    rules: &[Rule],
    target: &TargetAddr,
    bypass_lan: bool,
) -> Action {
    match mode {
        RouteMode::Global => Action::Proxy,
        RouteMode::Direct => Action::Direct,
        RouteMode::Rule => {
            for rule in rules {
                if let Matcher::MatchAll = rule.matcher {
                    // Safe defaults: never tunnel local/private destinations unless an
                    // explicit rule above said otherwise.
                    return if bypass_lan && is_builtin_direct(target) {
                        Action::Direct
                    } else {
                        rule.action
                    };
                }
                if rule.matches(target) {
                    return rule.action;
                }
            }
            if bypass_lan && is_builtin_direct(target) {
                Action::Direct
            } else {
                Action::Proxy
            }
        }
    }
}

fn is_builtin_direct(target: &TargetAddr) -> bool {
    let host = target.host.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".local") || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return true;
        }
    }
    false
}

/// Parse a `host:port` string for listeners.
pub fn parse_listen(s: &str, default_port: u16) -> Result<std::net::SocketAddr, String> {
    let (host, port) = split_host_port(s).ok_or_else(|| format!("invalid address “{s}”"))?;
    let port = port.unwrap_or(default_port);
    let host = if host.is_empty() {
        "127.0.0.1".to_string()
    } else {
        host
    };
    let addr = format!(
        "{}:{port}",
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        }
    );
    addr.parse::<std::net::SocketAddr>()
        .map_err(|e| format!("invalid listen address “{s}”: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(lines: &[&str]) -> Vec<Rule> {
        parse_rules(&lines.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn matches_domains_and_ips() {
        let r = rules(&[
            "DOMAIN-SUFFIX,example.com,DIRECT",
            "DOMAIN,exact.org,BLOCK",
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "DOMAIN-KEYWORD,ads,BLOCK",
            "MATCH,PROXY",
        ]);
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("example.com", 443)),
            Action::Direct
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("a.b.example.com", 80)),
            Action::Direct
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("notexample.com", 80)),
            Action::Proxy
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("exact.org", 80)),
            Action::Block
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("sub.exact.org", 80)),
            Action::Proxy
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("10.1.2.3", 80)),
            Action::Direct
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("my-ads-host.net", 80)),
            Action::Block
        );
    }

    #[test]
    fn builtin_direct_for_local() {
        let r = vec![];
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("localhost", 22)),
            Action::Direct
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("192.168.1.1", 80)),
            Action::Direct
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("127.0.0.1", 80)),
            Action::Direct
        );
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("example.com", 443)),
            Action::Proxy
        );
        assert_eq!(
            decide(RouteMode::Global, &r, &TargetAddr::new("192.168.1.1", 80)),
            Action::Proxy
        );
        assert_eq!(
            decide(RouteMode::Direct, &r, &TargetAddr::new("example.com", 80)),
            Action::Direct
        );
    }

    #[test]
    fn bypass_lan_can_be_disabled() {
        let r = rules(&["MATCH,PROXY"]);
        assert_eq!(
            decide(RouteMode::Rule, &r, &TargetAddr::new("192.168.1.1", 80)),
            Action::Direct
        );
        assert_eq!(
            decide_opts(
                RouteMode::Rule,
                &r,
                &TargetAddr::new("192.168.1.1", 80),
                false
            ),
            Action::Proxy
        );
        // Explicit user rules still win when built-in bypass is off.
        let r2 = rules(&["IP-CIDR,192.168.0.0/16,DIRECT", "MATCH,PROXY"]);
        assert_eq!(
            decide_opts(
                RouteMode::Rule,
                &r2,
                &TargetAddr::new("192.168.1.1", 80),
                false
            ),
            Action::Direct
        );
    }

    #[test]
    fn rejects_bad_rule() {
        assert!(Rule::parse("NOPE,x,DIRECT").is_err());
        assert!(Rule::parse("DOMAIN,x").is_err());
        assert!(Rule::parse("IP-CIDR,notanip,DIRECT").is_err());
    }
}
