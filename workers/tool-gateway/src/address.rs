//! Last check before a socket opens. Policy already approved the addresses; this
//! guard makes a policy mistake unable to reach the host or the control plane.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

#[derive(Debug, Clone, Default)]
pub struct AddressGuard {
    denied: Vec<IpNet>,
    #[cfg(test)]
    pub allow_loopback: bool,
}

impl AddressGuard {
    pub fn new(denied: Vec<IpNet>) -> Self {
        Self {
            denied,
            #[cfg(test)]
            allow_loopback: false,
        }
    }

    pub fn permits(&self, address: IpAddr) -> bool {
        #[cfg(test)]
        if self.allow_loopback && address.is_loopback() {
            return true;
        }
        let address = address.to_canonical();
        !never_reachable(address) && !self.denied.iter().any(|net| net.contains(&address))
    }
}

fn never_reachable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => never_reachable_v4(v4),
        IpAddr::V6(v6) => never_reachable_v6(v6),
    }
}

fn never_reachable_v4(address: Ipv4Addr) -> bool {
    let [first, ..] = address.octets();
    address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || first == 0
        || first >= 240
}

fn never_reachable_v6(address: Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();
    address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
        || first & 0xffc0 == 0xfe80
        // Transition ranges carry an IPv4 destination that policy never saw.
        || (first == 0x0064 && second == 0xff9b)
        || first == 0x2002
        || (first == 0x2001 && second == 0)
        // ::/96, the deprecated IPv4-compatible range.
        || address.to_bits() >> 32 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn permits(guard: &AddressGuard, address: &str) -> bool {
        guard.permits(address.parse().unwrap())
    }

    #[test]
    fn local_and_transition_addresses_are_never_reachable() {
        let guard = AddressGuard::default();
        for address in [
            "127.0.0.1",
            "127.9.9.9",
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::7f00:1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001:0:1::1",
        ] {
            assert!(!permits(&guard, address), "{address}");
        }
    }

    #[test]
    fn configured_networks_are_denied_in_mapped_form_too() {
        let guard = AddressGuard::new(vec!["172.29.0.0/16".parse().unwrap()]);
        assert!(!permits(&guard, "172.29.1.2"));
        assert!(!permits(&guard, "::ffff:172.29.1.2"));
        assert!(permits(&guard, "172.30.1.2"));
        assert!(permits(&guard, "93.184.216.34"));
        assert!(permits(&guard, "2606:4700::1111"));
    }
}
