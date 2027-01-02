//! Adding, looking up and deleting the unicast addresses of interfaces.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry,
    FreeMibTable, GetUnicastIpAddressTable, InitializeUnicastIpAddressEntry,
    MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;
const IP_DAD_STATE_PREFERRED: i32 = 4;
/// How long an address held by another interface (one still going away) is tried again.
const ADD_BUDGET: Duration = Duration::from_secs(3);
const ADD_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Puts an address on the adapter; one it has already is fine.
///
/// Windows reports success, or `ERROR_OBJECT_ALREADY_EXISTS`, for an address that another
/// interface holds and then leaves the adapter without it, so the address table decides.
fn add_address(
    luid: &NET_LUID_LH,
    address: IpAddr,
    prefix: u8,
    deadline: Instant,
) -> io::Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.Address = sockaddr_of(address);
    row.OnLinkPrefixLength = prefix;
    row.DadState = IP_DAD_STATE_PREFERRED;
    // SAFETY: every bit pattern of the LUID is a valid `u64`.
    let ours = unsafe { luid.Value };
    loop {
        let result = unsafe { CreateUnicastIpAddressEntry(&row) };
        if result != 0 && result != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(io::Error::new(
                io::Error::from_raw_os_error(result as i32).kind(),
                format!("the TUN adapter address could not be set (Windows error {result})"),
            ));
        }
        if interfaces_with(address)?
            .iter()
            .any(|holder| unsafe { holder.Value } == ours)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let reason = other_holder(luid, address).unwrap_or_else(|| {
                format!("{address} is not on the adapter (Windows result {result})")
            });
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("the TUN adapter address could not be set: {reason}"),
            ));
        }
        thread::sleep(ADD_RETRY_DELAY);
    }
}

/// Puts the adapter's own address on it; with `optional`, one held elsewhere is left out.
pub(crate) fn add_own_address(
    luid: &NET_LUID_LH,
    address: IpAddr,
    prefix: u8,
    optional: bool,
) -> io::Result<()> {
    match add_address(luid, address, prefix, Instant::now() + ADD_BUDGET) {
        Err(error) if optional && error.kind() == io::ErrorKind::AddrInUse => Ok(()),
        added => added,
    }
}

/// Adds `add` to the adapter, noting in `carried` what it took. Every address is tried, so
/// one held elsewhere does not keep the others off; they share one retry budget, and the
/// first failure is returned.
pub(crate) fn add_extra_addresses(
    luid: &NET_LUID_LH,
    add: Vec<(IpAddr, u8)>,
    carried: &mut Vec<(IpAddr, u8)>,
) -> io::Result<()> {
    let deadline = Instant::now() + ADD_BUDGET;
    let mut failed = Ok(());
    for entry in add {
        match add_address(luid, entry.0, entry.1, deadline) {
            Ok(()) => carried.push(entry),
            Err(error) => failed = failed.and(Err(error)),
        }
    }
    failed
}

/// Deletes an address of the adapter; one that is already gone is fine.
///
/// Windows answers `ERROR_INVALID_PARAMETER`, not `ERROR_NOT_FOUND`, for an address the
/// adapter does not carry (seen when another interface holds it), so that code counts as
/// "gone" only after the address table confirms the adapter does not have it.
pub(crate) fn delete_address(
    luid: &NET_LUID_LH,
    address: IpAddr,
    sockaddr: SOCKADDR_INET,
) -> io::Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.Address = sockaddr;
    let result = unsafe { DeleteUnicastIpAddressEntry(&row) };
    if result == 0 || result == ERROR_NOT_FOUND {
        return Ok(());
    }
    // SAFETY: every bit pattern of the LUID is a valid `u64`.
    let ours = unsafe { luid.Value };
    if result == ERROR_INVALID_PARAMETER
        && !interfaces_with(address)?
            .iter()
            .any(|holder| unsafe { holder.Value } == ours)
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::Error::from_raw_os_error(result as i32).kind(),
        format!("the TUN adapter address could not be removed (Windows error {result})"),
    ))
}

/// Says which other interface has `address`, for an error message; `None` when none does.
pub(crate) fn other_holder(luid: &NET_LUID_LH, address: IpAddr) -> Option<String> {
    // SAFETY: every bit pattern of the LUID is a valid `u64`.
    let ours = unsafe { luid.Value };
    let holder = interfaces_with(address)
        .ok()?
        .into_iter()
        .find(|holder| unsafe { holder.Value } != ours)?;
    let mut alias = [0_u16; 257];
    let named =
        unsafe { ConvertInterfaceLuidToAlias(&holder, alias.as_mut_ptr(), alias.len()) } == 0;
    let name = if named {
        let end = alias.iter().position(|&unit| unit == 0).unwrap_or(0);
        String::from_utf16_lossy(&alias[..end])
    } else {
        "unknown".to_owned()
    };
    Some(format!(
        "{address} is already in use by the network interface \"{name}\"; \
         if another VPN or proxy program owns it, close that program"
    ))
}

/// The interfaces that carry `address` now.
fn interfaces_with(address: IpAddr) -> io::Result<Vec<NET_LUID_LH>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
    let result = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
    if result == ERROR_NOT_FOUND {
        return Ok(Vec::new());
    }
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    // SAFETY: the table holds `NumEntries` rows and is freed below.
    let holders = unsafe {
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let holders = rows
            .iter()
            .filter(|row| row_address(&row.Address) == Some(address))
            .map(|row| row.InterfaceLuid)
            .collect();
        FreeMibTable(table as *const core::ffi::c_void);
        holders
    };
    Ok(holders)
}

fn sockaddr_of(address: IpAddr) -> SOCKADDR_INET {
    // SAFETY: an all-zero `SOCKADDR_INET` is a valid value.
    let mut sockaddr: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match address {
        IpAddr::V4(v4) => {
            sockaddr.Ipv4.sin_family = AF_INET;
            sockaddr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sockaddr.Ipv6.sin6_family = AF_INET6;
            sockaddr.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sockaddr
}

fn row_address(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: `si_family` says which member of the union is set.
    unsafe {
        match address.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}
