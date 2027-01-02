//! The networks of this machine's interfaces, per platform (spec §15.4).

use std::net::IpAddr;

use outbound_mesh::IpNet;

/// The networks of this machine's interfaces but loopback and the tunnel's
/// own, with their prefix lengths; `None` when they cannot be read, so that
/// no advertised subnet is routed into the mesh until a read succeeds (spec
/// §15.4). The tunnel's interface is the one that carries any of `own`, the
/// mesh networks' virtual addresses: until the client has given it those
/// addresses, its other address ranges count as this machine's (an
/// advertised subnet overlapping them stays local; `mesh-status.md`). A
/// network wider than /8 or /7 (such as a missing or empty mask) is left
/// out.
#[cfg(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "linux",
    target_os = "android"
))]
pub(crate) fn local_networks(own: &[IpAddr]) -> Option<Vec<IpNet>> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn prefix_of(mask: &[u8]) -> u8 {
        let ones: u32 = mask.iter().map(|byte| byte.count_ones()).sum();
        u8::try_from(ones).unwrap_or(u8::MAX)
    }

    /// `N` bytes of a socket address from getifaddrs, from byte `offset`
    /// on. Apple systems may hand out a mask shorter than its family's
    /// address: the bytes past its `sa_len` read as zero.
    fn bytes<const N: usize>(address: *const libc::sockaddr, offset: usize) -> [u8; N] {
        let mut out = [0u8; N];
        // SAFETY: a socket address from getifaddrs is valid for its length
        // (`sa_len` on Apple systems, its family's size elsewhere), which
        // the caller picked `offset + N` within.
        unsafe {
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            let length = usize::from((*address).sa_len);
            #[cfg(not(any(target_os = "ios", target_os = "macos")))]
            let length = offset + N;
            if length > offset {
                std::ptr::copy_nonoverlapping(
                    address.cast::<u8>().add(offset),
                    out.as_mut_ptr(),
                    (length - offset).min(N),
                );
            }
        }
        out
    }

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }
    // Every address of an interface that is up, but loopback, with the
    // interface's name.
    let mut found: Vec<(String, IpAddr, u8)> = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: `cursor` points into the list getifaddrs returned.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        if entry.ifa_flags & (libc::IFF_LOOPBACK as libc::c_uint) != 0
            || entry.ifa_flags & (libc::IFF_UP as libc::c_uint) == 0
        {
            continue;
        }
        // SAFETY: a non-null name from getifaddrs is a C string.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: a non-null address from getifaddrs.
        let family = libc::c_int::from(unsafe { (*entry.ifa_addr).sa_family });
        // The IPv4 address sits at byte 4 of `sockaddr_in`, the IPv6 one at
        // byte 8 of `sockaddr_in6`.
        let address = match family {
            libc::AF_INET => Some((
                IpAddr::V4(Ipv4Addr::from(bytes::<4>(entry.ifa_addr, 4))),
                prefix_of(&bytes::<4>(entry.ifa_netmask, 4)),
            )),
            libc::AF_INET6 => {
                let mut address = bytes::<16>(entry.ifa_addr, 8);
                // Apple kernels keep the scope of a link-local address in
                // bytes 2 and 3.
                if address[0] == 0xfe && address[1] & 0xc0 == 0x80 {
                    address[2] = 0;
                    address[3] = 0;
                }
                Some((
                    IpAddr::V6(Ipv6Addr::from(address)),
                    prefix_of(&bytes::<16>(entry.ifa_netmask, 8)),
                ))
            }
            _ => None,
        };
        found.extend(address.map(|(address, prefix)| (name, address, prefix)));
    }
    // SAFETY: `head` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    Some(interface_networks(found, own))
}

/// The networks of `found` (interface name, address, prefix length) but
/// those of an interface that carries any of `own`, and those wider than
/// /8 (IPv4) or /7 (IPv6). A physical interface that carries one of the
/// mesh addresses (an address conflict) is left out whole, like the
/// tunnel's.
#[cfg(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "linux",
    target_os = "android",
    windows
))]
pub(super) fn interface_networks(found: Vec<(String, IpAddr, u8)>, own: &[IpAddr]) -> Vec<IpNet> {
    let tunnel: std::collections::BTreeSet<&str> = found
        .iter()
        .filter(|(_, address, _)| own.contains(address))
        .map(|(name, _, _)| name.as_str())
        .collect();
    found
        .iter()
        .filter(|(name, address, prefix)| {
            // Wider than /8 or /7 (a default route split in halves or
            // quarters, an empty mask): not a network of this machine
            // (spec §15.4 leaves out prefixes shorter than /8 and /7).
            let widest = if address.is_ipv4() { 8 } else { 7 };
            *prefix >= widest && !tunnel.contains(name.as_str())
        })
        .filter_map(|(_, address, prefix)| IpNet::new(*address, *prefix))
        .collect()
}

/// Windows: every unicast address of `GetUnicastIpAddressTable` with its
/// on-link prefix length, keyed by interface index (the adapter's name
/// stands for it), then the same rules as the other platforms: loopback
/// addresses and addresses not usable yet (a tentative or invalid one, as
/// on a disconnected adapter) are left out, the tunnel's adapter is the
/// one that carries any of `own`, and wider networks go. `None` when the
/// table cannot be read.
#[cfg(windows)]
pub(crate) fn local_networks(own: &[IpAddr]) -> Option<Vec<IpNet>> {
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: the function fills `table`, freed below.
    let code = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
    if code == ERROR_NOT_FOUND {
        // No unicast address at all: a successful, empty read.
        return Some(Vec::new());
    }
    if code != NO_ERROR || table.is_null() {
        return None;
    }
    // SAFETY: the call returned a valid table of `NumEntries` rows, which
    // stay valid until `FreeMibTable` below.
    let found: Vec<(String, IpAddr, u8)> = unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        rows.iter()
            .filter_map(|row| {
                let dad: i32 = row.DadState;
                windows_entry(
                    row.InterfaceIndex,
                    sockaddr_ip(&row.Address)?,
                    row.OnLinkPrefixLength,
                    dad,
                )
            })
            .collect()
    };
    // SAFETY: `table` came from `GetUnicastIpAddressTable`, freed once.
    unsafe { FreeMibTable(table.cast()) };
    Some(interface_networks(found, own))
}

/// The address of a Windows socket address, `None` for a family other than
/// IPv4 and IPv6.
#[cfg(windows)]
pub(crate) fn sockaddr_ip(
    sockaddr: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    // SAFETY: the family tells which member of the union is valid.
    unsafe {
        match sockaddr.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                sockaddr.Ipv4.sin_addr.S_un.S_addr,
            )))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sockaddr.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// One row of the unicast address table as an entry for
/// `interface_networks` (the interface index as its name), `None` for a
/// loopback address or one whose duplicate-address state is neither
/// preferred nor deprecated (`NL_DAD_STATE` 4 and 3: the others are
/// tentative, invalid or duplicate, as on an adapter without a link).
#[cfg(windows)]
pub(crate) fn windows_entry(
    interface_index: u32,
    address: IpAddr,
    prefix: u8,
    dad_state: i32,
) -> Option<(String, IpAddr, u8)> {
    const DEPRECATED: i32 = 3;
    const PREFERRED: i32 = 4;
    if address.is_loopback() || !matches!(dad_state, DEPRECATED | PREFERRED) {
        return None;
    }
    Some((interface_index.to_string(), address, prefix))
}

#[cfg(not(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "linux",
    target_os = "android",
    windows
)))]
pub(crate) fn local_networks(_own: &[IpAddr]) -> Option<Vec<IpNet>> {
    None
}
