//! Pure nftables script generation for Linux capture (tested on every OS). Applied with `nft -f -`.

use std::fmt::Write;
use std::net::IpAddr;

/// Idempotent delete: declaring the table first makes `delete` succeed even when it does not exist.
pub fn cleanup() -> String {
    "table inet proxyline\ndelete table inet proxyline\n".to_string()
}

/// Full ruleset, replacing any stale table in the same transaction.
/// Marked (own) traffic and loopback/bypass destinations return; other TCP is redirected to
/// `redirect_port`. With `quic_drop`, unmarked UDP/443 is dropped (nft cannot match a PID).
pub fn ruleset(redirect_port: u16, mark: u32, bypass: &[(IpAddr, u8)], quic_drop: bool) -> String {
    let mut s = cleanup();
    s.push_str("table inet proxyline {\n  chain nat_out {\n    type nat hook output priority -100; policy accept;\n");
    let _ = writeln!(s, "    meta mark {mark:#x} return");
    s.push_str("    ip daddr 127.0.0.0/8 return\n    ip6 daddr ::1 return\n");
    for (fam, v6) in [("ip", false), ("ip6", true)] {
        let set: Vec<String> = bypass.iter().filter(|(a, _)| a.is_ipv6() == v6).map(|(a, p)| format!("{a}/{p}")).collect();
        if !set.is_empty() {
            let _ = writeln!(s, "    {fam} daddr {{ {} }} return", set.join(", "));
        }
    }
    let _ = writeln!(s, "    meta l4proto tcp redirect to :{redirect_port}\n  }}");
    if quic_drop {
        s.push_str("  chain filter_out {\n    type filter hook output priority 0; policy accept;\n");
        let _ = writeln!(s, "    meta mark {mark:#x} return\n    udp dport 443 drop\n  }}");
    }
    s.push_str("}\n");
    s
}

#[cfg(test)]
#[test]
fn ruleset_mark_bypass_and_redirect() {
    let bypass = [("10.0.0.0".parse().unwrap(), 8), ("192.168.0.0".parse().unwrap(), 16), ("fc00::".parse().unwrap(), 7)];
    let r = ruleset(18080, 0x5050, &bypass, false);
    let pos = |needle: &str| r.find(needle).unwrap_or_else(|| panic!("missing {needle:?} in\n{r}"));
    let mark = pos("meta mark 0x5050 return");
    let v4 = pos("ip daddr { 10.0.0.0/8, 192.168.0.0/16 } return");
    let v6 = pos("ip6 daddr { fc00::/7 } return");
    let redirect = pos("meta l4proto tcp redirect to :18080");
    assert!(mark < v4 && v4 < redirect && v6 < redirect, "mark/bypass must return before redirect");
    assert!(pos("type nat hook output priority -100;") < mark);
    assert!(!r.contains("udp dport 443"));
    assert!(!ruleset(1, 1, &[], false).contains("daddr {"), "no empty sets");
}

#[cfg(test)]
#[test]
fn ruleset_quic_drop_toggle() {
    let on = ruleset(18080, 0x5050, &[], true);
    assert!(on.contains("type filter hook output priority 0;"));
    let (mark, drop) = (on.rfind("meta mark 0x5050 return").unwrap(), on.find("udp dport 443 drop").unwrap());
    assert!(mark < drop, "own (marked) UDP is exempt");
    assert!(!ruleset(18080, 0x5050, &[], false).contains("udp dport 443"));
}

#[cfg(test)]
#[test]
fn cleanup_deletes_table() {
    let c = cleanup();
    assert!(c.contains("delete table inet proxyline"));
    assert!(c.find("table inet proxyline").unwrap() < c.find("delete").unwrap(), "declare-then-delete never errors");
    assert!(ruleset(18080, 0x5050, &[], true).starts_with(&c), "stale table deleted on start");
}
