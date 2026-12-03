//! Socket owner + executable path lookups, per OS.

#[cfg(all(windows, feature = "windivert"))]
pub use win::{exe_path, tcp_owner};

#[cfg(windows)]
mod win {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::PathBuf;
    use windows::Win32::Foundation::{CloseHandle, FALSE};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        // SAFETY: plain Win32 calls; the handle is closed below and buf outlives the call.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid).ok()?;
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
            let _ = CloseHandle(h);
            r.ok()?;
            Some(String::from_utf16_lossy(&buf[..len as usize]).into())
        }
    }

    /// Fetches the owner-PID TCP table for `af` (2 = v4, 23 = v6) as raw rows after the u32 count.
    fn table(af: u32) -> Option<(Vec<u8>, usize)> {
        let mut size = 0u32;
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..4 {
            // SAFETY: buf has `size` writable bytes (or is null when size is 0, to query the size).
            let ptr = if buf.is_empty() { None } else { Some(buf.as_mut_ptr().cast()) };
            let rc = unsafe { GetExtendedTcpTable(ptr, &mut size, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0) };
            if rc == 0 && !buf.is_empty() {
                let n = u32::from_ne_bytes(buf[..4].try_into().ok()?) as usize;
                return Some((buf, n));
            }
            buf = vec![0u8; size as usize + 4096];
            size = buf.len() as u32;
        }
        None
    }

    fn rows<T: Copy>(af: u32) -> Vec<T> {
        let Some((buf, n)) = table(af) else { return vec![] };
        // Rows start after dwNumEntries, at the row type's alignment (4 for both row types).
        let off = std::mem::align_of::<T>().max(4);
        let max = (buf.len() - off) / std::mem::size_of::<T>();
        // SAFETY: n.min(max) rows of plain-old-data T lie within buf; read_unaligned tolerates Vec<u8> alignment.
        (0..n.min(max)).map(|i| unsafe { buf.as_ptr().add(off).cast::<T>().add(i).read_unaligned() }).collect()
    }

    /// One-shot owner lookup for a local TCP endpoint (exact local address, or a wildcard-bound socket).
    pub fn tcp_owner(local: SocketAddr) -> Option<u32> {
        let port = local.port();
        let net_port = |p: u32| u16::from_be(p as u16);
        match local.ip().to_canonical() {
            IpAddr::V4(ip) => rows::<MIB_TCPROW_OWNER_PID>(2)
                .into_iter()
                .filter(|r| net_port(r.dwLocalPort) == port)
                .find(|r| {
                    let a = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
                    a == ip || a.is_unspecified()
                })
                .map(|r| r.dwOwningPid),
            IpAddr::V6(ip) => rows::<MIB_TCP6ROW_OWNER_PID>(23)
                .into_iter()
                .filter(|r| net_port(r.dwLocalPort) == port)
                .find(|r| {
                    let a = Ipv6Addr::from(r.ucLocalAddr);
                    a == ip || a.is_unspecified()
                })
                .map(|r| r.dwOwningPid),
        }
    }

    #[cfg(test)]
    #[test]
    fn owner_lookup_finds_own_test_socket() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        assert_eq!(tcp_owner(addr), Some(std::process::id()), "listener via GetExtendedTcpTable");
        let c = std::net::TcpStream::connect(addr).unwrap();
        assert_eq!(tcp_owner(c.local_addr().unwrap()), Some(std::process::id()), "connected socket");
        let (exe, me) = (exe_path(std::process::id()).unwrap(), std::env::current_exe().unwrap());
        assert!(exe.to_string_lossy().eq_ignore_ascii_case(&me.to_string_lossy()), "{exe:?} vs {me:?}");
    }
}

#[cfg(target_os = "linux")]
pub use linux::tcp_owner;

/// `/proc/net/tcp{,6}` row lookup: inode of the socket whose local endpoint is `local`.
#[cfg(any(target_os = "linux", test))]
pub fn proc_net_inode(table: &str, local: std::net::SocketAddr) -> Option<u64> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let hex_ip = |h: &str| -> Option<IpAddr> {
        // The kernel prints each 32-bit word in host byte order.
        let words: Vec<u32> = (0..h.len() / 8).map(|i| u32::from_str_radix(&h[i * 8..i * 8 + 8], 16)).collect::<Result<_, _>>().ok()?;
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        match bytes.len() {
            4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
            16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
            _ => None,
        }
    };
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (ip, port) = f.get(1)?.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let ip = hex_ip(ip)?.to_canonical();
        (port == local.port() && ip == local.ip().to_canonical()).then(|| f.get(9)?.parse().ok())?
    })
}

#[cfg(test)]
#[test]
fn proc_net_tcp_parse() {
    let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
             0: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n   \
             1: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 777 1\n";
    if cfg!(target_endian = "little") {
        assert_eq!(proc_net_inode(t, "127.0.0.1:50000".parse().unwrap()), Some(777));
        assert_eq!(proc_net_inode(t, "127.0.0.1:8080".parse().unwrap()), Some(4242));
        assert_eq!(proc_net_inode(t, "127.0.0.2:8080".parse().unwrap()), None);
    }
    let t6 = "hdr\n 0: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 99 1\n";
    if cfg!(target_endian = "little") {
        assert_eq!(proc_net_inode(t6, "127.0.0.1:8080".parse().unwrap()), Some(99), "v4-mapped row");
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const TTL: Duration = Duration::from_secs(30);
    type Cache = HashMap<(u16, u64), (Instant, u32, Option<PathBuf>)>;
    static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

    fn pid_of_inode(inode: u64) -> Option<u32> {
        let needle = format!("socket:[{inode}]");
        std::fs::read_dir("/proc").ok()?.flatten().find_map(|p| {
            let pid: u32 = p.file_name().to_str()?.parse().ok()?;
            let hit = std::fs::read_dir(p.path().join("fd")).ok()?.flatten().any(|fd| {
                std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == needle.as_str())
            });
            hit.then_some(pid)
        })
    }

    /// Owner of the local TCP endpoint `local`: `/proc/net/tcp{,6}` -> inode -> `/proc/*/fd` -> exe.
    /// Cached by `(local_port, inode)` for 30 s. Blocking (filesystem scan).
    pub fn tcp_owner(local: SocketAddr) -> Option<(u32, Option<PathBuf>)> {
        let inode = ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .find_map(|f| super::proc_net_inode(&std::fs::read_to_string(f).ok()?, local))?;
        let key = (local.port(), inode);
        let now = Instant::now();
        {
            let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
            let c = c.get_or_insert_with(HashMap::new);
            c.retain(|_, (t, _, _)| now.duration_since(*t) < TTL);
            if let Some((_, pid, exe)) = c.get(&key) {
                return Some((*pid, exe.clone()));
            }
        }
        let pid = pid_of_inode(inode)?;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
        let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        c.get_or_insert_with(HashMap::new).insert(key, (now, pid, exe.clone()));
        Some((pid, exe))
    }
}

#[cfg(target_os = "macos")]
pub use mac::{exe_path, owner};

/// Hand-written libproc FFI (no bindgen). Offsets from <sys/proc_info.h> (64-bit, stable since 10.5).
#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::{c_int, c_void};
    use std::path::PathBuf;

    unsafe extern "C" {
        fn proc_listpids(kind: u32, typeinfo: u32, buffer: *mut c_void, buffersize: c_int) -> c_int;
        fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: *mut c_void, buffersize: c_int) -> c_int;
        fn proc_pidfdinfo(pid: c_int, fd: c_int, flavor: c_int, buffer: *mut c_void, buffersize: c_int) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const PATH_MAX: usize = 4096;
    /// sizeof(struct socket_fdinfo)
    const SOCKET_FDINFO: usize = 792;
    // Offsets inside socket_fdinfo: pfi (24) + socket_info{vinfo_stat (136), so, pcb, type, protocol, ...}.
    const SOI_PROTOCOL: usize = 24 + 136 + 16 + 4;
    // soi_proto.pri_in.insi_lport (network byte order in an int); same offset for the TCP variant.
    const INSI_LPORT: usize = 264 + 4;

    fn i32_at(b: &[u8], o: usize) -> i32 {
        i32::from_ne_bytes(b[o..o + 4].try_into().unwrap_or_default())
    }

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        let mut buf = vec![0u8; PATH_MAX];
        // SAFETY: buf has PATH_MAX writable bytes.
        let n = unsafe { proc_pidpath(pid as c_int, buf.as_mut_ptr().cast(), PATH_MAX as u32) };
        (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned().into())
    }

    /// Owner PID of the TCP (`udp == false`) or UDP socket bound to local `port`. Scans all processes.
    // ponytail: O(processes x fds) per lookup; add a (proto, port) cache if it shows up in profiles.
    pub fn owner(udp: bool, port: u16) -> Option<u32> {
        let want_proto = if udp { 17 } else { 6 };
        let mut pids = vec![0i32; 8192];
        // SAFETY: pids has the stated number of writable bytes.
        let n = unsafe { proc_listpids(PROC_ALL_PIDS, 0, pids.as_mut_ptr().cast(), (pids.len() * 4) as c_int) };
        let mut fds = vec![0u8; 8 * 4096];
        let mut si = vec![0u8; SOCKET_FDINFO];
        for &pid in pids.iter().take((n.max(0) / 4) as usize).filter(|&&p| p > 0) {
            // SAFETY: fds has the stated number of writable bytes; entries are proc_fdinfo {i32 fd, u32 type}.
            let m = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), fds.len() as c_int) };
            for e in fds[..(m.max(0) as usize).min(fds.len())].chunks_exact(8) {
                if u32::from_ne_bytes(e[4..8].try_into().ok()?) != PROX_FDTYPE_SOCKET {
                    continue;
                }
                let fd = i32_at(e, 0);
                // SAFETY: si has SOCKET_FDINFO writable bytes.
                let r = unsafe {
                    proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, si.as_mut_ptr().cast(), SOCKET_FDINFO as c_int)
                };
                if r as usize >= SOCKET_FDINFO
                    && i32_at(&si, SOI_PROTOCOL) == want_proto
                    && u16::from_be(i32_at(&si, INSI_LPORT) as u16) == port
                {
                    return Some(pid as u32);
                }
            }
        }
        None
    }
}

/// A running program, for the GUI's app picker. `name` is what an `App` rule matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningApp {
    pub name: String,
    pub path: Option<std::path::PathBuf>,
    /// OS component, or a process this user can't inspect (service, other user).
    pub system: bool,
}

/// Running programs, one per file name (case-insensitive), user apps first, then by name.
pub fn running_apps() -> Vec<RunningApp> {
    let mut apps: Vec<RunningApp> = Vec::new();
    for a in list() {
        if a.name.is_empty() {
            continue;
        }
        match apps.iter_mut().find(|x| x.name.eq_ignore_ascii_case(&a.name)) {
            // Keep the most informative entry (a readable path wins).
            Some(x) if x.path.is_none() && a.path.is_some() => *x = a,
            Some(_) => {}
            None => apps.push(a),
        }
    }
    apps.sort_by_cached_key(|a| (a.system, a.name.to_lowercase()));
    apps
}

#[cfg(windows)]
fn list() -> Vec<RunningApp> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
    let mut out = Vec::new();
    // SAFETY: plain Win32 snapshot walk; `e.dwSize` is set and the handle is closed below.
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
        let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let n = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
            let name = String::from_utf16_lossy(&e.szExeFile[..n]);
            let pid = e.th32ProcessID;
            // pid 0/4 are the Idle and System pseudo-processes.
            if pid > 4 {
                let path = win::exe_path(pid);
                let system = path.as_ref().is_none_or(|p| p.to_string_lossy().to_lowercase().starts_with(&windir));
                out.push(RunningApp { name, path, system });
            }
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

#[cfg(target_os = "linux")]
fn list() -> Vec<RunningApp> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return vec![] };
    dir.flatten()
        .filter(|d| d.file_name().to_str().is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit())))
        .filter_map(|d| {
            let path = std::fs::read_link(d.path().join("exe")).ok();
            let name = match &path {
                Some(p) => p.file_name()?.to_string_lossy().into_owned(),
                // Another user's process: fall back to comm. Kernel threads (empty cmdline) are skipped.
                None => {
                    std::fs::read(d.path().join("cmdline")).ok().filter(|c| !c.is_empty())?;
                    std::fs::read_to_string(d.path().join("comm")).ok()?.trim().to_owned()
                }
            };
            // Unreadable exe = root/other user (daemons, services).
            let system = path.is_none();
            Some(RunningApp { name, path, system })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn list() -> Vec<RunningApp> {
    unsafe extern "C" {
        fn proc_listpids(kind: u32, typeinfo: u32, buffer: *mut std::ffi::c_void, buffersize: std::ffi::c_int) -> std::ffi::c_int;
    }
    let mut pids = vec![0i32; 8192];
    // SAFETY: pids has the stated number of writable bytes.
    let n = unsafe { proc_listpids(1, 0, pids.as_mut_ptr().cast(), (pids.len() * 4) as std::ffi::c_int) };
    pids.iter()
        .take((n.max(0) / 4) as usize)
        .filter(|&&p| p > 0)
        .filter_map(|&pid| {
            let path = mac::exe_path(pid as u32)?;
            let name = path.file_name()?.to_string_lossy().into_owned();
            let system = ["/System/", "/usr/", "/sbin/", "/bin/", "/Library/Apple/"].iter().any(|p| path.starts_with(p));
            Some(RunningApp { name, path: Some(path), system })
        })
        .collect()
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn list() -> Vec<RunningApp> {
    vec![]
}

#[cfg(test)]
#[test]
fn running_apps_lists_this_test_binary() {
    let me = std::env::current_exe().unwrap();
    let me = me.file_name().unwrap().to_string_lossy();
    let apps = running_apps();
    assert!(apps.iter().any(|a| a.name.eq_ignore_ascii_case(&me) && !a.system), "{me} not in {} apps", apps.len());
    let mut names: Vec<_> = apps.iter().map(|a| a.name.to_lowercase()).collect();
    names.dedup();
    assert_eq!(names.len(), apps.len(), "one entry per name");
}
