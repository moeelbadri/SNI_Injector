use crate::{
    profile::{self, command, output, Profile},
    proxy, routing, telemetry, Result,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::windows::io::AsRawHandle,
    path::Path,
    process::{Child, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    },
};

struct Job(HANDLE);
// SAFETY: Job handles are process-wide kernel objects, not thread-affine.
unsafe impl Send for Job {}
impl Job {
    fn new() -> Result<Self> {
        // SAFETY: No name/security descriptor; Windows initializes the returned handle.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let job = Self(handle);
        // SAFETY: Zero-initialized Windows structure, correct size passed to the OS.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(job)
    }
    fn assign(&self, child: &mut Child) -> Result<()> {
        // SAFETY: Both handles are owned and remain alive throughout the call.
        if unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle().cast()) } == 0 {
            let error = std::io::Error::last_os_error().to_string();
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok(())
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct Adapter {
    handle: HANDLE,
    close: unsafe extern "system" fn(HANDLE),
    _library: libloading::Library,
}
// SAFETY: Wintun adapter handles are not thread-affine and this owner serializes their lifetime.
unsafe impl Send for Adapter {}
impl Adapter {
    fn create() -> Result<Self> {
        let path = profile::tool("wintun.dll")?;
        // SAFETY: Load the installed Wintun API by absolute path. Keep the DLL loaded until after close.
        unsafe {
            let library = libloading::Library::new(path).map_err(|e| e.to_string())?;
            let create: libloading::Symbol<
                unsafe extern "system" fn(
                    *const u16,
                    *const u16,
                    *const std::ffi::c_void,
                ) -> HANDLE,
            > = library
                .get(b"WintunCreateAdapter\0")
                .map_err(|e| e.to_string())?;
            let close = *library
                .get::<unsafe extern "system" fn(HANDLE)>(b"WintunCloseAdapter\0")
                .map_err(|e| e.to_string())?;
            let name: Vec<u16> = routing::VPN_ADAPTER.encode_utf16().chain([0]).collect();
            let kind: Vec<u16> = "CloakLink".encode_utf16().chain([0]).collect();
            let handle = create(name.as_ptr(), kind.as_ptr(), std::ptr::null());
            if handle.is_null() {
                return Err(format!(
                    "Cannot create VPN adapter: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self {
                handle,
                close,
                _library: library,
            })
        }
    }
}
impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: All tunnel children have stopped before closing the owned adapter and unloading Wintun.
        unsafe { (self.close)(self.handle) };
    }
}

pub enum StartError {
    Config(String),
    Cancelled,
    Retryable(String),
}

impl StartError {
    pub fn message(&self) -> String {
        match self {
            Self::Config(message) | Self::Retryable(message) => message.clone(),
            Self::Cancelled => "Connection attempt was cancelled.".into(),
        }
    }
}

impl From<String> for StartError {
    fn from(error: String) -> Self {
        if error == profile::CANCELLED {
            Self::Cancelled
        } else {
            Self::Retryable(error)
        }
    }
}

fn cancelled(stop: &AtomicBool) -> std::result::Result<(), StartError> {
    if stop.load(Ordering::SeqCst) {
        Err(StartError::Cancelled)
    } else {
        Ok(())
    }
}

fn mode_after_policy_apply(current: &str) -> String {
    if current == "proxy" {
        current.into()
    } else {
        "policy".into()
    }
}

#[derive(Clone, Copy, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStats {
    pub uptime_seconds: u64,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    download_bytes_per_second: f64,
    upload_bytes_per_second: f64,
    #[serde(skip)]
    sample: Option<(Instant, u64, u64)>,
}

impl TrafficStats {
    fn update(&mut self, response: &str, now: Instant) {
        let counter = |name: &str| {
            response.lines().find_map(|line| {
                let (key, value) = line.split_once(',')?;
                (key == name).then(|| value.parse::<u64>().ok()).flatten()
            })
        };
        // Read from TUN means upload; writing to TUN delivers downloaded payload to this PC.
        let (Some(upload), Some(download)) = (
            counter("TUN/TAP read bytes"),
            counter("TUN/TAP write bytes"),
        ) else {
            return;
        };
        self.upload_bytes = upload;
        self.download_bytes = download;
        if let Some((at, previous_upload, previous_download)) = self.sample {
            let elapsed = now.duration_since(at).as_secs_f64();
            // Heartbeat and UI polls can land together. Don't replace a useful rate with a millisecond sample.
            if elapsed < 1.0 {
                return;
            }
            self.upload_bytes_per_second = upload.saturating_sub(previous_upload) as f64 / elapsed;
            self.download_bytes_per_second =
                download.saturating_sub(previous_download) as f64 / elapsed;
        }
        self.sample = Some((now, upload, download));
    }
}

#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivePolicy {
    pub session: String,
    pub revision: String,
    // If false, policy/revision describe only the last acknowledgement, not current routing.
    pub confirmed: bool,
    pub policy: routing::Policy,
}

struct PolicyController {
    client: reqwest::blocking::Client,
    port: u16,
    secret: String,
    view: ActivePolicy,
}

impl PolicyController {
    fn new(port: u16, secret: String) -> Result<Self> {
        Ok(Self {
            client: reqwest::blocking::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())?,
            port,
            secret,
            view: ActivePolicy {
                session: uuid::Uuid::new_v4().to_string(),
                revision: "0".into(),
                confirmed: true,
                policy: routing::Policy {
                    default: routing::Route::Vpn,
                    rules: vec![],
                },
            },
        })
    }

    fn apply(
        &mut self,
        session: &str,
        base_revision: &str,
        policy: routing::Policy,
    ) -> Result<ActivePolicy> {
        policy.validate(false)?;
        if session != self.view.session || base_revision != self.view.revision {
            return Err("Policy session/revision changed; reload before applying.".into());
        }
        if !self.view.confirmed {
            return Err(
                "Policy state is unknown. Reconnect before applying another update.".into(),
            );
        }
        let next = routing::next_revision(base_revision)?;
        let body =
            serde_json::to_vec(&policy.engine_update(base_revision)).map_err(|e| e.to_string())?;
        if body.len() > 1024 * 1024 {
            return Err("Policy exceeds the engine's 1 MiB limit.".into());
        }
        // Once sent, a lost reply is not proof of rejection. Never retry or save an uncertain update.
        self.view.confirmed = false;
        let response = self.client.put(format!("http://127.0.0.1:{}/cloaklink/policy", self.port))
            .bearer_auth(&self.secret)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body).send()
            .map_err(|_| "Policy apply outcome is unknown (engine reply unavailable). Reconnect; nothing was saved.")?;
        if response.status().is_client_error() && response.status() != reqwest::StatusCode::CONFLICT
        {
            self.view.confirmed = true;
            return Err(format!(
                "Engine rejected policy ({}); active and saved policies are unchanged.",
                response.status()
            ));
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!(
                "Engine policy state is unknown ({}). Reconnect; nothing was saved.",
                response.status()
            ));
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Ack {
            revision: String,
            default: routing::Route,
            rule_count: usize,
        }
        let mut bytes = vec![];
        response
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| "Policy acknowledgement was interrupted. Reconnect; nothing was saved.")?;
        let ack: Ack = serde_json::from_slice(&bytes)
            .map_err(|_| "Invalid policy acknowledgement. Reconnect; nothing was saved.")?;
        if bytes.len() > 4096
            || ack.revision != next
            || ack.default != policy.default
            || ack.rule_count != policy.rules.iter().filter(|r| r.enabled).count()
        {
            return Err(
                "Policy acknowledgement did not match the request. Reconnect; nothing was saved."
                    .into(),
            );
        }
        self.view = ActivePolicy {
            session: self.view.session.clone(),
            revision: next,
            confirmed: true,
            policy,
        };
        Ok(self.view.clone())
    }
}

pub struct Tunnel {
    pub mode: String,
    pub apps: Vec<String>,
    pub proxy: Option<proxy::Endpoints>,
    pub proxy_error: Option<String>,
    proxy_child: Option<Child>,
    proxy_api_port: u16,
    proxy_api_secret: String,
    children: Vec<Child>,
    // The Job kills children on crashes; the private directory holds active plaintext only.
    _job: Job,
    _adapter: Adapter,
    _proxy_firewall: Option<proxy::Firewall>,
    _mode_firewall: Option<proxy::Firewall>,
    directory: tempfile::TempDir,
    management_port: u16,
    management_password: String,
    ready: bool,
    connected_at: Option<Instant>,
    traffic: TrafficStats,
    pub monitor: Option<telemetry::Monitor>,
    policy: PolicyController,
}

fn port() -> Result<u16> {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .map_err(|e| e.to_string())
}

fn network() -> Result<(String, String, Vec<String>)> {
    let script = "$ErrorActionPreference='Stop'; $r=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Where-Object {$_.InterfaceAlias -notlike 'CloakLink*'} | Sort-Object @{Expression={$_.RouteMetric + $_.ifMetric}} | Select-Object -First 1; if(!$r){throw 'No physical Internet route found'}; $dns=Get-DnsClientServerAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses | Select-Object -First 1; if(!$dns){throw 'The Internet adapter needs an IPv4 DNS server'}; $routes=@(Get-NetRoute | Where-Object {$_.NextHop -in @('0.0.0.0','::') -and $_.DestinationPrefix -notin @('0.0.0.0/0','::/0') -and $_.InterfaceAlias -notlike 'CloakLink*'} | Select-Object -ExpandProperty DestinationPrefix); @{physical=$r.InterfaceAlias;dns=$dns;routes=$routes} | ConvertTo-Json -Compress";
    let bytes = output(
        command("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]),
        &[],
        20,
    )?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let physical = value["physical"]
        .as_str()
        .ok_or("No physical adapter")?
        .to_owned();
    let dns = value["dns"]
        .as_str()
        .ok_or("No physical DNS resolver")?
        .to_owned();
    let routes = value["routes"]
        .as_array()
        .ok_or("No local routes")?
        .iter()
        .filter_map(|s| s.as_str().map(String::from))
        .collect();
    Ok((physical, dns, routes))
}

impl Tunnel {
    pub fn start(
        profile: &Profile,
        mode: &str,
        apps: &[String],
        proxy_settings: &proxy::ProxySettings,
        policy: &routing::Policy,
        directory: &Path,
        stop: &AtomicBool,
    ) -> std::result::Result<Self, StartError> {
        policy.validate(false).map_err(StartError::Config)?;
        if !matches!(mode, "system" | "apps" | "policy" | "proxy") {
            return Err(StartError::Config("Unknown routing mode.".into()));
        }
        if mode == "apps" && apps.is_empty() && !proxy_settings.enabled {
            return Err(StartError::Config(
                "Choose at least one application or enable the LAN proxies.".into(),
            ));
        }
        if mode == "apps" {
            for app in apps {
                if !Path::new(app).is_file() {
                    return Err(StartError::Config(format!(
                        "Application no longer exists: {app}"
                    )));
                }
            }
        }
        use windows_sys::Win32::{
            Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        let mut token = std::ptr::null_mut();
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut length = 0;
        // SAFETY: Valid current-process handle and correctly sized writable token information.
        let elevated = unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                false
            } else {
                let ok = GetTokenInformation(
                    token,
                    TokenElevation,
                    (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                    std::mem::size_of_val(&elevation) as u32,
                    &mut length,
                );
                CloseHandle(token);
                ok != 0 && elevation.TokenIsElevated != 0
            }
        };
        if !elevated {
            return Err(StartError::Config("Run CloakLink as administrator to create Windows tunnel adapters. Inspection and profile retrieval do not require local elevation.".into()));
        }
        let lan_proxy = match mode {
            "proxy" => Some(
                proxy_settings
                    .resolve_required()
                    .map_err(StartError::Config)?,
            ),
            "policy" => None,
            _ => proxy_settings.resolve().map_err(StartError::Config)?,
        };
        let cloak = profile::tool("ck-client.exe").map_err(StartError::Config)?;
        let openvpn = profile::tool("openvpn.exe").map_err(StartError::Config)?;
        let sing_box = profile::tool("cloaklink-engine.exe").map_err(StartError::Config)?;
        let wintun = profile::tool("wintun.dll").map_err(StartError::Config)?;
        cancelled(stop)?;
        let (physical, local_dns, local_routes) = network().map_err(StartError::Retryable)?;
        cancelled(stop)?;
        let capture = mode != "proxy";
        let mut config = if capture {
            routing::configuration(
                &profile.metadata.server_ip,
                &physical,
                &local_dns,
                &local_routes,
            )
        } else {
            routing::proxy_mode_configuration(
                lan_proxy
                    .as_ref()
                    .ok_or_else(|| StartError::Config("Proxy settings are required.".into()))?,
                &physical,
                &local_dns,
            )
        };
        let runtime = profile::secure_temp(directory).map_err(StartError::Retryable)?;
        let local_port = port().map_err(StartError::Retryable)?;
        let management_port = port().map_err(StartError::Retryable)?;
        let management_password = uuid::Uuid::new_v4().to_string();
        let telemetry_port = port().map_err(StartError::Retryable)?;
        let telemetry_secret = uuid::Uuid::new_v4().to_string();
        config["experimental"] = json!({"clash_api":{
            "external_controller":format!("127.0.0.1:{telemetry_port}"),
            "secret":telemetry_secret
        }});
        config["dns"]["reverse_mapping"] = json!(true);
        // Cloak v2.12 servers spread the OpenVPN stream across these outer TCP connections.
        let cloak_config = json!({"Transport":"direct","ProxyMethod":"openvpn","EncryptionMethod":"aes-gcm","UID":profile.uid,"PublicKey":profile.public_key,"ServerName":profile.metadata.sni,"BrowserSig":"chrome","NumConn":8,"StreamTimeout":300});
        fs::write(
            runtime.path().join("cloak.json"),
            serde_json::to_vec(&cloak_config).map_err(|e| StartError::Retryable(e.to_string()))?,
        )
        .map_err(|e| StartError::Retryable(e.to_string()))?;
        fs::write(
            runtime.path().join("routing.json"),
            serde_json::to_vec(&config).map_err(|e| StartError::Retryable(e.to_string()))?,
        )
        .map_err(|e| StartError::Retryable(e.to_string()))?;
        fs::write(runtime.path().join("management.txt"), &management_password)
            .map_err(|e| StartError::Retryable(e.to_string()))?;
        // A high-metric default route permits IP_UNICAST_IF-bound sockets without taking over the physical default.
        let ovpn = format!("client\ndev tun\nwindows-driver wintun\ndev-node \"{}\"\ndisable-dco\nproto tcp-client\nremote 127.0.0.1 {}\nnobind\nresolv-retry 10\nconnect-retry-max 2\nconnect-timeout 15\npersist-key\nremote-cert-tls server\ntls-version-min 1.2\nkey-direction 1\ncipher {}\ndata-ciphers {}\nauth {}\nroute-nopull\nroute 0.0.0.0 0.0.0.0 vpn_gateway 9999\nverb 3\nmanagement 127.0.0.1 {} management.txt\n<ca>\n{}\n</ca>\n<cert>\n{}\n</cert>\n<key>\n{}\n</key>\n<tls-auth>\n{}\n</tls-auth>\n", routing::VPN_ADAPTER,local_port,profile.cipher,profile.data_ciphers,profile.auth,management_port,profile.ca,profile.cert,profile.private_key,profile.tls_auth);
        fs::write(runtime.path().join("client.ovpn"), ovpn)
            .map_err(|e| StartError::Retryable(e.to_string()))?;
        fs::copy(&wintun, runtime.path().join("wintun.dll"))
            .map_err(|e| StartError::Retryable(e.to_string()))?;
        // OpenVPN loads Wintun next to its executable. Copy the installed runtime and DLLs into the private session.
        let source = openvpn
            .parent()
            .ok_or_else(|| StartError::Config("Invalid OpenVPN location".into()))?;
        for entry in fs::read_dir(source).map_err(|e| StartError::Retryable(e.to_string()))? {
            let path = entry
                .map_err(|e| StartError::Retryable(e.to_string()))?
                .path();
            if path.file_name().is_some_and(|n| n == "openvpn.exe")
                || path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
            {
                fs::copy(
                    &path,
                    runtime.path().join(
                        path.file_name()
                            .ok_or_else(|| StartError::Config("Invalid runtime file".into()))?,
                    ),
                )
                .map_err(|e| StartError::Retryable(e.to_string()))?;
            }
        }
        cancelled(stop)?;
        match profile::output_cancel(
            command(&sing_box)
                .current_dir(runtime.path())
                .args(["check", "-c", "routing.json"]),
            &[],
            15,
            stop,
        ) {
            Ok(_) => {}
            Err(error) if error == profile::CANCELLED => return Err(StartError::Cancelled),
            Err(error) => return Err(StartError::Config(error)),
        }
        cancelled(stop)?;
        let mut tunnel = Self {
            mode: mode.into(),
            apps: apps.to_vec(),
            proxy: if mode == "proxy" {
                lan_proxy.as_ref().map(proxy::LanProxy::endpoints)
            } else {
                None
            },
            proxy_error: None,
            proxy_child: None,
            proxy_api_port: port().map_err(StartError::Retryable)?,
            proxy_api_secret: uuid::Uuid::new_v4().to_string(),
            children: vec![],
            _job: Job::new().map_err(StartError::Retryable)?,
            _adapter: Adapter::create().map_err(StartError::Retryable)?,
            _proxy_firewall: None,
            _mode_firewall: None,
            directory: runtime,
            management_port,
            management_password,
            ready: false,
            connected_at: None,
            traffic: TrafficStats::default(),
            monitor: None,
            policy: PolicyController::new(telemetry_port, telemetry_secret.clone())
                .map_err(StartError::Retryable)?,
        };
        let mut cmd = command(cloak);
        cmd.args([
            "-c",
            "cloak.json",
            "-s",
            &profile.metadata.server_ip,
            "-p",
            &profile.metadata.cloak_port.to_string(),
            "-i",
            "127.0.0.1",
            "-l",
            &local_port.to_string(),
        ]);
        cancelled(stop)?;
        tunnel
            .spawn(&mut cmd, "cloak.log")
            .map_err(StartError::Retryable)?;
        cancelled(stop)?;
        let start = Instant::now();
        loop {
            cancelled(stop)?;
            tunnel.check().map_err(StartError::Retryable)?;
            if TcpStream::connect_timeout(
                &format!("127.0.0.1:{local_port}")
                    .parse()
                    .map_err(|_| StartError::Config("Invalid local port".into()))?,
                Duration::from_millis(100),
            )
            .is_ok()
            {
                break;
            }
            if start.elapsed() > Duration::from_secs(10) {
                return Err(StartError::Retryable(
                    "Cloak did not open its local listener.".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        cancelled(stop)?;
        tunnel
            .spawn(
                command(tunnel.directory.path().join("openvpn.exe"))
                    .args(["--config", "client.ovpn"]),
                "openvpn.log",
            )
            .map_err(StartError::Retryable)?;
        cancelled(stop)?;
        tunnel.wait_log("openvpn.log", "Initialization Sequence Completed", 60, stop)?;
        cancelled(stop)?;
        // OpenVPN reports completion before Windows duplicate-address detection finishes.
        profile::output_cancel(
            command("powershell.exe").args([
                "-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; $end=(Get-Date).AddSeconds(15); do { if(Get-NetIPAddress -InterfaceAlias 'CloakLink VPN' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.AddressState -eq 'Preferred'}) {exit 0}; Start-Sleep -Milliseconds 200 } while((Get-Date) -lt $end); throw 'VPN adapter IPv4 address did not become ready'",
            ]),
            &[],
            20,
            stop,
        )
        .map_err(StartError::from)?;
        cancelled(stop)?;
        if !capture {
            let proxy = lan_proxy
                .as_ref()
                .ok_or_else(|| StartError::Config("Proxy settings are required.".into()))?;
            // Keep the scoped firewall rule only for this proxy-mode session.
            tunnel._mode_firewall =
                Some(proxy::Firewall::allow(proxy, &sing_box).map_err(StartError::Retryable)?);
            cancelled(stop)?;
        }
        cancelled(stop)?;
        tunnel
            .spawn(
                command(&sing_box).args(["run", "-c", "routing.json"]),
                "routing.log",
            )
            .map_err(StartError::Retryable)?;
        cancelled(stop)?;
        tunnel.wait_log("routing.log", "sing-box started", 20, stop)?;
        let session = tunnel.policy.view.session.clone();
        tunnel
            .policy
            .apply(&session, "0", policy.clone())
            .map_err(StartError::Retryable)?;
        cancelled(stop)?;
        tunnel.ready = true;
        tunnel.connected_at = Some(Instant::now());
        tunnel.check().map_err(StartError::Retryable)?;
        let primary_origin = if mode == "proxy" { "lanProxy" } else { "pc" };
        tunnel.monitor = Some(
            telemetry::Monitor::start(
                directory,
                mode,
                telemetry_port,
                telemetry_secret,
                primary_origin,
            )
            .map_err(StartError::Retryable)?,
        );
        cancelled(stop)?;
        if capture && mode != "policy" {
            if let Some(proxy) = &lan_proxy {
                tunnel
                    .start_proxy(proxy, Some(stop))
                    .map_err(StartError::from)?;
            }
        }
        let traffic = tunnel.traffic();
        if let Some(monitor) = &mut tunnel.monitor {
            monitor.sample(traffic);
        }
        Ok(tunnel)
    }

    pub fn policy(&self) -> ActivePolicy {
        self.policy.view.clone()
    }

    pub fn apply_policy(
        &mut self,
        session: &str,
        base_revision: &str,
        policy: routing::Policy,
    ) -> Result<ActivePolicy> {
        self.check()?;
        let applied = self.policy.apply(session, base_revision, policy)?;
        self.mode = mode_after_policy_apply(&self.mode);
        Ok(applied)
    }

    pub fn traffic(&self) -> TrafficStats {
        TrafficStats {
            uptime_seconds: self.connected_at.map_or(0, |at| at.elapsed().as_secs()),
            ..self.traffic
        }
    }

    fn stop_proxy(&mut self) {
        if let Some(mut child) = self.proxy_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self._proxy_firewall = None;
        self.proxy = None;
        if let Some(monitor) = &mut self.monitor {
            monitor.proxy_api = None;
        }
    }

    fn start_proxy(&mut self, proxy: &proxy::LanProxy, stop: Option<&AtomicBool>) -> Result<()> {
        let sing_box = profile::tool("sing-box.exe")?;
        let mut config = routing::proxy_configuration(proxy);
        config["experimental"] = json!({"clash_api":{
            "external_controller":format!("127.0.0.1:{}", self.proxy_api_port),
            "secret":self.proxy_api_secret
        }});
        fs::write(
            self.directory.path().join("proxy.json"),
            serde_json::to_vec(&config).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        if stop.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(profile::CANCELLED.into());
        }
        output(
            command(&sing_box).current_dir(self.directory.path()).args([
                "check",
                "-c",
                "proxy.json",
            ]),
            &[],
            15,
        )?;
        if stop.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(profile::CANCELLED.into());
        }
        self._proxy_firewall = Some(proxy::Firewall::allow(proxy, &sing_box)?);
        if stop.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(profile::CANCELLED.into());
        }
        self.proxy_child = Some(self.spawn_child(
            command(&sing_box).args(["run", "-c", "proxy.json"]),
            "proxy.log",
        )?);
        if stop.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(profile::CANCELLED.into());
        }
        let start = Instant::now();
        loop {
            if stop.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Err(profile::CANCELLED.into());
            }
            if let Some(exit) = self
                .proxy_child
                .as_mut()
                .ok_or("LAN proxy stopped")?
                .try_wait()
                .map_err(|e| e.to_string())?
            {
                return Err(format!(
                    "LAN proxy failed ({exit}): {}",
                    fs::read_to_string(self.directory.path().join("proxy.log")).unwrap_or_default()
                ));
            }
            if fs::read_to_string(self.directory.path().join("proxy.log"))
                .unwrap_or_default()
                .contains("sing-box started")
            {
                break;
            }
            if start.elapsed() > Duration::from_secs(15) {
                return Err("LAN proxy startup timed out.".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.proxy = Some(proxy.endpoints());
        self.proxy_error = None;
        if let Some(monitor) = &mut self.monitor {
            monitor.proxy_api = Some((self.proxy_api_port, self.proxy_api_secret.clone()));
        }
        Ok(())
    }

    pub fn change_proxy_interface(&mut self, settings: &proxy::ProxySettings) -> Result<()> {
        if self.mode == "proxy" {
            return Err("Disconnect before changing proxy settings in Proxy mode.".into());
        }
        if self.mode == "policy" {
            return Err("LAN proxies are available in VPN mode only.".into());
        }
        let proxy = settings
            .resolve()?
            .ok_or("Enable LAN proxies before changing their adapter.")?;
        if !self.ready {
            return Err("Wait for the VPN to connect.".into());
        }
        // Only the LAN process is replaced. The VPN, capture process and session counters stay intact.
        self.stop_proxy();
        if let Err(error) = self.start_proxy(&proxy, None) {
            self.stop_proxy();
            self.proxy_error = Some(format!(
                "LAN sharing stopped: {error} VPN remains connected; choose an adapter and retry."
            ));
            return Err(self.proxy_error.clone().unwrap_or(error));
        }
        Ok(())
    }

    fn spawn(&mut self, cmd: &mut std::process::Command, log: &str) -> Result<()> {
        let child = self.spawn_child(cmd, log)?;
        self.children.push(child);
        Ok(())
    }

    fn spawn_child(&self, cmd: &mut std::process::Command, log: &str) -> Result<Child> {
        let file = fs::File::create(self.directory.path().join(log)).map_err(|e| e.to_string())?;
        let mut child = cmd
            .current_dir(self.directory.path())
            .stdin(Stdio::null())
            .stdout(file.try_clone().map_err(|e| e.to_string())?)
            .stderr(file)
            .spawn()
            .map_err(|e| e.to_string())?;
        self._job.assign(&mut child)?;
        Ok(child)
    }

    fn wait_log(
        &mut self,
        file: &str,
        marker: &str,
        timeout: u64,
        stop: &AtomicBool,
    ) -> std::result::Result<(), StartError> {
        let start = Instant::now();
        loop {
            cancelled(stop)?;
            self.check().map_err(StartError::Retryable)?;
            if fs::read_to_string(self.directory.path().join(file))
                .unwrap_or_default()
                .contains(marker)
            {
                return Ok(());
            }
            if start.elapsed() > Duration::from_secs(timeout) {
                return Err(StartError::Retryable(format!(
                    "Tunnel startup timed out at {file}. {}",
                    self.diagnostics()
                )));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn diagnostics(&self) -> String {
        ["cloak.log", "openvpn.log", "routing.log"]
            .iter()
            .filter_map(|name| fs::read_to_string(self.directory.path().join(name)).ok())
            .flat_map(|s| {
                s.lines()
                    .rev()
                    .take(4)
                    .map(String::from)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn check(&mut self) -> Result<()> {
        if let Some(child) = &mut self.proxy_child {
            if let Some(exit) = child.try_wait().map_err(|e| e.to_string())? {
                self.stop_proxy();
                self.proxy_error = Some(format!("LAN sharing stopped ({exit}). VPN remains connected; apply the adapter again to retry."));
            }
        }
        for child in &mut self.children {
            if let Some(exit) = child.try_wait().map_err(|e| e.to_string())? {
                return Err(format!(
                    "A tunnel component stopped ({exit}). {}",
                    self.diagnostics()
                ));
            }
        }
        if self.ready {
            let address = format!("127.0.0.1:{}", self.management_port)
                .parse()
                .map_err(|_| "Invalid management port")?;
            let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(1))
                .map_err(|_| "OpenVPN management connection was lost.")?;
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .map_err(|e| e.to_string())?;
            socket
                .set_write_timeout(Some(Duration::from_secs(1)))
                .map_err(|e| e.to_string())?;
            socket
                .write_all(format!("{}\nstate\nstatus 3\n", self.management_password).as_bytes())
                .map_err(|e| e.to_string())?;
            let mut response = String::new();
            let mut buffer = [0u8; 1024];
            while response.lines().filter(|line| *line == "END").count() < 2
                && response.len() < 16384
            {
                let count = socket
                    .read(&mut buffer)
                    .map_err(|_| "OpenVPN did not report its current connection state.")?;
                if count == 0 {
                    break;
                }
                response.push_str(&String::from_utf8_lossy(&buffer[..count]));
            }
            if !response
                .lines()
                .any(|line| line.contains(",CONNECTED,SUCCESS,"))
            {
                return Err("OpenVPN is no longer connected. The tunnel has been stopped; reconnect to try again.".into());
            }
            self.traffic.update(&response, Instant::now());
            let traffic = self.traffic();
            if let Some(monitor) = &mut self.monitor {
                monitor.sample(traffic);
            }
        }
        Ok(())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop_proxy();
        if let Some(monitor) = &mut self.monitor {
            // Explicit disconnect reports save failures. Exit/crash recovery retains the last checkpoint.
            let _ = monitor.finish("completed");
        }
        // Remove capture first. A stopped tunnel is fail-open, not a persistent machine-wide kill switch.
        if self.children.len() == 3 {
            if let Some(router) = self.children.last_mut() {
                let _ = router.kill();
                let _ = router.wait();
            }
        }
        if let Ok(address) = format!("127.0.0.1:{}", self.management_port).parse() {
            if let Ok(mut socket) = TcpStream::connect_timeout(&address, Duration::from_millis(300))
            {
                let _ = socket.set_write_timeout(Some(Duration::from_millis(300)));
                let _ = socket.write_all(
                    format!("{}\nsignal SIGTERM\n", self.management_password).as_bytes(),
                );
                std::thread::sleep(Duration::from_millis(600));
            }
        }
        for child in self.children.iter_mut().rev() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_apply_keeps_proxy_mode_canonical() {
        assert_eq!(mode_after_policy_apply("proxy"), "proxy");
        assert_eq!(mode_after_policy_apply("system"), "policy");
        assert_eq!(mode_after_policy_apply("policy"), "policy");
    }

    #[test]
    fn session_stats_report_payload_directions_and_rates_over_elapsed_time() {
        let mut stats = TrafficStats::default();
        let start = Instant::now();
        stats.update("TUN/TAP read bytes,4096\r\nTUN/TAP write bytes,8192\r\nTCP/UDP read bytes,99999\r\nEND\r\n", start);
        stats.update(
            "TUN/TAP read bytes,6656\nTUN/TAP write bytes,18432\nEND\n",
            start + Duration::from_millis(2500),
        );
        // A nearby UI poll must retain the rate measured by the heartbeat.
        stats.update(
            "TUN/TAP read bytes,6656\nTUN/TAP write bytes,18432\nEND\n",
            start + Duration::from_millis(2600),
        );
        let visible = serde_json::to_value(stats).unwrap();
        assert_eq!(visible["uploadBytes"], 6656);
        assert_eq!(visible["downloadBytes"], 18432);
        assert_eq!(visible["uploadBytesPerSecond"], 1024.0);
        assert_eq!(visible["downloadBytesPerSecond"], 4096.0);
        assert_eq!(
            serde_json::to_value(TrafficStats::default()).unwrap()["downloadBytes"],
            0
        );
    }
}
