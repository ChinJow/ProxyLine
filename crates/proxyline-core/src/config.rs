//! Shared TOML config (GUI, TUI and CLI). Credentials are stored plain in an owner-only file.

use crate::parse::UpstreamSpec;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

pub type UpstreamId = u32;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub bind_addr: IpAddr,
    /// Inclusive range used to assign 1:1 local ports.
    pub port_range: (u16, u16),
    pub capture: Capture,
    pub health: Health,
    pub theme: Theme,
    pub upstreams: Vec<Upstream>,
    pub pools: Vec<Pool>,
    /// Ordered; first match wins. Applies to captured traffic only.
    pub rules: Vec<Rule>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port_range: (20000, 29999),
            capture: Capture::default(),
            health: Health::default(),
            theme: Theme::default(),
            upstreams: Vec::new(),
            pools: Vec::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upstream {
    pub id: UpstreamId,
    #[serde(flatten)]
    pub spec: UpstreamSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(default)]
    pub tls_insecure: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    RoundRobin,
    Random,
    /// Switches member every `ttl_secs`.
    Timed,
    /// Pins the pool member (not the member's exit IP) per `sticky_key` for `ttl_secs`.
    Sticky,
    Manual,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StickyKey {
    #[default]
    ClientAddr,
    ClientProcess,
    TargetDomain,
    Socks5Username,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pool {
    pub name: String,
    pub members: Vec<UpstreamId>,
    #[serde(default)]
    pub strategy: Strategy,
    #[serde(default)]
    pub sticky_key: StickyKey,
    #[serde(default = "default_ttl")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub on_failure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
}

fn default_ttl() -> u64 {
    600
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Upstream(UpstreamId),
    Pool(String),
    #[default]
    Direct,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatch {
    /// Executable name or path.
    App(String),
    /// Exact name or `*.suffix`.
    Domain(String),
    Cidr(IpNet),
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    pub target: Target,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    /// Only matched traffic is proxied; the rest goes Direct.
    #[default]
    Include,
    /// Matched apps go Direct; the rest goes to `default_target`.
    Exclude,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Capture {
    pub enabled: bool,
    pub mode: CaptureMode,
    pub default_target: Target,
    pub block_quic: bool,
}

impl Default for Capture {
    fn default() -> Self {
        Self { enabled: false, mode: CaptureMode::Include, default_target: Target::Direct, block_quic: true }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthMode {
    #[default]
    Handshake,
    Url,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Health {
    pub mode: HealthMode,
    /// `host:port` CONNECTed through the upstream in handshake mode.
    pub target: String,
    pub url: String,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub fail_threshold: u32,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            mode: HealthMode::Handshake,
            target: "www.google.com:443".into(),
            url: "http://www.gstatic.com/generate_204".into(),
            interval_secs: 60,
            timeout_secs: 10,
            fail_threshold: 3,
        }
    }
}

/// Dark only; just the accent is configurable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Theme {
    pub accent: String,
}

impl Default for Theme {
    fn default() -> Self {
        Self { accent: "#F2A65A".into() }
    }
}

impl Config {
    /// Missing file means defaults. Errors name the file (and `line:col` for TOML syntax) but
    /// never quote it: the offending line may hold a password.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bad = |msg: String| io::Error::new(io::ErrorKind::InvalidData, format!("{}{msg}", path.display()));
        let text = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        };
        let cfg: Self = toml::from_str(&text).map_err(|e| {
            let at = e.span().map_or(String::new(), |r| {
                let before = &text[..r.start];
                let line = before.matches('\n').count() + 1;
                let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
                format!(":{line}:{col}")
            });
            let mut msg = e.message().trim_end().to_owned();
            // serde echoes the bad value ("invalid type: integer `123`, ..."): it may be a password.
            if let (true, Some(a), Some(b)) = (msg.starts_with("invalid "), msg.find(" `"), msg.rfind('`'))
                && a < b
            {
                msg.replace_range(a..=b, "");
            }
            bad(format!("{at}: {msg}"))
        })?;
        cfg.validate().map_err(|e| bad(format!(": {e}")))?;
        Ok(cfg)
    }

    /// Invariants the engine relies on but serde can't express.
    pub fn validate(&self) -> Result<(), String> {
        let (lo, hi) = self.port_range;
        if lo == 0 || lo > hi {
            return Err(format!("port_range [{lo}, {hi}] is empty or inverted (needs 1 <= low <= high)"));
        }
        let mut ids = std::collections::HashSet::new();
        if let Some(u) = self.upstreams.iter().find(|u| !ids.insert(u.id)) {
            return Err(format!("duplicate upstream id {}", u.id));
        }
        let mut names = std::collections::HashSet::new();
        for p in &self.pools {
            if p.name.trim().is_empty() {
                return Err("a pool has an empty name".into());
            }
            if !names.insert(p.name.as_str()) {
                return Err(format!("duplicate pool name {:?}", p.name));
            }
            if let Some(m) = p.members.iter().find(|m| !ids.contains(*m)) {
                return Err(format!("pool {:?}: no upstream {m}", p.name));
            }
        }
        let h = &self.health;
        if h.fail_threshold == 0 || h.interval_secs == 0 || h.timeout_secs == 0 {
            return Err("health: fail_threshold, interval_secs and timeout_secs must be at least 1".into());
        }
        Ok(())
    }

    /// Atomic: write `<path>.tmp`, restrict it to the owner, rename over `path`.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(io::Error::other)?;
        write_owner_only(path, text.as_bytes())
    }
}

/// `PROXYLINE_CONFIG_DIR`, else (Unix under sudo) the invoking user's dir, else the platform dir.
pub fn config_dir() -> io::Result<PathBuf> {
    if let Some(d) = std::env::var_os("PROXYLINE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Ok(d.into());
    }
    let dir = directories::ProjectDirs::from("", "", "proxyline")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory"))?
        .config_dir()
        .to_path_buf();
    #[cfg(unix)]
    if let (Some(home), Some(base)) = (sudo_home(), directories::BaseDirs::new())
        && let Ok(rel) = dir.strip_prefix(base.home_dir())
    {
        return Ok(home.join(rel));
    }
    Ok(dir)
}

#[cfg(unix)]
fn sudo_home() -> Option<PathBuf> {
    let user = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty() && u != "root")?;
    if cfg!(target_os = "macos") {
        // ponytail: assumes the default /Users layout; use getpwnam if that ever differs.
        return Some(PathBuf::from("/Users").join(user));
    }
    std::fs::read_to_string("/etc/passwd").ok()?.lines().find_map(|l| {
        let f: Vec<_> = l.split(':').collect();
        (f.len() > 5 && f[0] == user).then(|| PathBuf::from(f[5]))
    })
}

/// Atomic owner-only write (also used for `control.json`).
pub fn write_owner_only(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        #[cfg(unix)]
        let missing: Vec<PathBuf> = dir.ancestors().take_while(|d| !d.as_os_str().is_empty() && !d.exists()).map(Path::to_path_buf).collect();
        std::fs::create_dir_all(dir)?;
        // Under sudo, directories we create must belong to the invoking user too, not root.
        #[cfg(unix)]
        missing.iter().try_for_each(|d| chown_to_sudo_user(d))?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    set_owner_only(&tmp)?;
    std::fs::rename(&tmp, path)
}

/// Unix: mode 0600 (and chown to `SUDO_UID` when running under sudo).
#[cfg(unix)]
pub fn set_owner_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    chown_to_sudo_user(path)
}

#[cfg(unix)]
fn chown_to_sudo_user(path: &Path) -> io::Result<()> {
    let id = |k| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    if let (Some(uid), gid) = (id("SUDO_UID"), id("SUDO_GID")) {
        std::os::unix::fs::chown(path, Some(uid), gid)?;
    }
    Ok(())
}

/// Windows: protected DACL with one full-access ACE for the current user's SID.
#[cfg(windows)]
pub fn set_owner_only(path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, DACL_SECURITY_INFORMATION, GetLengthSid,
        InitializeAcl, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
    };
    use windows::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    use windows::core::PCWSTR;

    let user = win::current_user_sid()?;
    let sid = PSID(user.as_ptr() as *mut _);
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `sid` points into `user`, which outlives every call; the ACL buffer is u32-aligned
    // and sized for one ACE plus the SID.
    unsafe {
        let len = size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() + GetLengthSid(sid) as usize;
        let mut buf = vec![0u32; len.div_ceil(4)];
        let acl = buf.as_mut_ptr() as *mut ACL;
        InitializeAcl(acl, (buf.len() * 4) as u32, ACL_REVISION).map_err(io::Error::other)?;
        AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS.0, sid).map_err(io::Error::other)?;
        let err = SetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            PSID::default(),
            PSID::default(),
            Some(acl),
            None,
        );
        if err != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
    }
    Ok(())
}

/// Whether `path` is restricted the way [`set_owner_only`] leaves it (tests and audits).
#[cfg(unix)]
pub fn is_owner_only(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o777 == 0o600)
}

/// Whether `path` has a protected DACL whose only ACE is the current user's.
#[cfg(windows)]
pub fn is_owner_only(path: &Path) -> io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    };
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let me = win::current_user_sid()?;
    // SAFETY: reads the DACL of an existing file; the descriptor is freed before returning.
    unsafe {
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        );
        if err != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        let (mut control, mut rev) = (0u16, 0u32);
        let mut ace = std::ptr::null_mut();
        let ok = GetSecurityDescriptorControl(sd, &mut control, &mut rev).is_ok()
            && control & SE_DACL_PROTECTED.0 != 0
            && !dacl.is_null()
            && (*dacl).AceCount == 1
            && GetAce(dacl, 0, &mut ace).is_ok()
            && EqualSid(
                PSID(std::ptr::addr_of!((*(ace as *const ACCESS_ALLOWED_ACE)).SidStart) as *mut _),
                PSID(me.as_ptr() as *mut _),
            )
            .is_ok();
        let _ = LocalFree(HLOCAL(sd.0));
        Ok(ok)
    }
}

#[cfg(windows)]
pub(crate) mod win {
    use std::io;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// The current user's SID, copied out of a `TOKEN_USER` buffer (the SID lives inside it).
    pub fn current_user_sid() -> io::Result<Vec<u8>> {
        // SAFETY: plain Win32 token query into a buffer of the size the first call reports.
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(io::Error::other)?;
            let mut len = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let r = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len);
            let _ = CloseHandle(token);
            r.map_err(io::Error::other)?;
            let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
            let n = windows::Win32::Security::GetLengthSid(sid) as usize;
            Ok(std::slice::from_raw_parts(sid.0 as *const u8, n).to_vec())
        }
    }
}

#[cfg(test)]
use crate::parse::Protocol;
#[cfg(test)]
use crate::secret::Secret;

#[cfg(test)]
fn tmp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("proxyline-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn roundtrip_toml() {
    let mut c = Config::default();
    assert_eq!(c.theme.accent, "#F2A65A");
    assert_eq!(c.bind_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(c.health.fail_threshold, 3);
    c.upstreams.push(Upstream {
        id: 1,
        spec: UpstreamSpec {
            protocol: Protocol::Socks5,
            host: "::1".into(),
            port: 1080,
            user: Some("u".into()),
            pass: Some(Secret::new("p@ss:word")),
        },
        local_port: Some(20001),
        tls_insecure: true,
    });
    c.upstreams.push(Upstream {
        id: 2,
        spec: UpstreamSpec { host: "h.io".into(), port: 80, ..Default::default() },
        ..Default::default()
    });
    c.pools.push(Pool {
        name: "p".into(),
        members: vec![1, 2],
        strategy: Strategy::Sticky,
        sticky_key: StickyKey::Socks5Username,
        ttl_secs: 30,
        on_failure: true,
        listen_port: Some(30000),
    });
    c.rules = vec![
        Rule { matcher: RuleMatch::App("chrome.exe".into()), target: Target::Pool("p".into()) },
        Rule { matcher: RuleMatch::Domain("*.example.com".into()), target: Target::Upstream(1) },
        Rule { matcher: RuleMatch::Cidr("10.0.0.0/8".parse().unwrap()), target: Target::Direct },
        Rule { matcher: RuleMatch::Any, target: Target::Direct },
    ];
    c.capture.mode = CaptureMode::Exclude;
    c.capture.default_target = Target::Pool("p".into());
    c.health.mode = HealthMode::Url;

    let dir = tmp_dir("roundtrip");
    let path = dir.join("config.toml");
    assert_eq!(Config::load(&path).unwrap(), Config::default());
    c.save(&path).unwrap();
    c.save(&path).unwrap(); // rename over an existing file
    assert_eq!(Config::load(&path).unwrap(), c);
    // Partial files fill in defaults.
    std::fs::write(&path, "port_range = [1, 2]\n").unwrap();
    let p = Config::load(&path).unwrap();
    assert_eq!((p.port_range, p.theme.accent.as_str()), ((1, 2), "#F2A65A"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_errors_name_the_spot_never_the_secret() {
    let dir = tmp_dir("load-errors");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    let err = |text: &str| {
        std::fs::write(&path, text).unwrap();
        Config::load(&path).unwrap_err().to_string()
    };
    // Syntax error: file:line:col, never the line itself.
    let e = err("port_range = [1, 2]\n\n[[upstreams]]\nid = 1\nhost = \"h\"\nport = 1\npass \"Load-7c1e-secret\"\n");
    assert!(e.starts_with(&format!("{}:7:6: ", path.display())), "{e}");
    assert!(!e.contains("Load-7c1e-secret") && !e.contains('|'), "the line is never quoted: {e}");
    // Type error on a password: serde's echo of the value is cut.
    let e = err("[[upstreams]]\nid = 1\nhost = \"h\"\nport = 1\npass = 7319\n");
    assert!(e.starts_with(&path.display().to_string()) && e.contains("invalid type") && !e.contains("7319"), "{e}");

    let up = |id| format!("[[upstreams]]\nid = {id}\nhost = \"h\"\nport = 1\npass = \"Load-7c1e-secret\"\n");
    let pool = |name: &str, m: &str| format!("[[pools]]\nname = \"{name}\"\nmembers = [{m}]\n");
    for (text, want) in [
        (format!("{}{}", up(1), up(1)), "duplicate upstream id 1"),
        (format!("{}{}", up(1), pool("p", "9")), "pool \"p\": no upstream 9"),
        (format!("{}{}{}", up(1), pool("p", "1"), pool("p", "")), "duplicate pool name \"p\""),
        (pool(" ", ""), "empty name"),
        ("port_range = [30000, 20000]\n".into(), "port_range [30000, 20000] is empty or inverted"),
        ("port_range = [0, 10]\n".into(), "is empty or inverted"),
        ("[health]\nfail_threshold = 0\n".into(), "must be at least 1"),
        ("[health]\ninterval_secs = 0\n".into(), "must be at least 1"),
    ] {
        let e = err(&text);
        assert!(e.starts_with(&path.display().to_string()) && e.contains(want), "{want}: {e}");
        assert!(!e.contains("Load-7c1e-secret"));
    }
    std::fs::write(&path, format!("port_range = [5, 5]\n{}{}", up(1), pool("p", "1"))).unwrap();
    assert!(Config::load(&path).is_ok(), "a one-port range and a valid pool load");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn owner_only_permissions() {
    let dir = tmp_dir("perms");
    let path = dir.join("config.toml");
    Config::default().save(&path).unwrap();
    assert!(is_owner_only(&path).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}
