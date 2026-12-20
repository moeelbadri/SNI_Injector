#![windows_subsystem = "windows"]

mod processes;
mod profile;
mod proxy;
mod routing;
mod supervisor;
mod telemetry;
mod tunnel;

use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, TryLockError,
    },
    thread::JoinHandle,
    time::Duration,
};
use tauri::Manager;
use tunnel::StartError;

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Serialize, Deserialize)]
struct Settings {
    host: String,
    user: String,
    port: u16,
    container: String,
    auth: String,
    #[serde(default = "default_sni")]
    sni: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    key_passphrase: String,
    #[serde(default)]
    proxy: proxy::ProxySettings,
    #[serde(default)]
    apps: Vec<String>,
    #[serde(default)]
    policy: Option<routing::SavedPolicy>,
}

fn default_sni() -> String {
    "www.instagram.com".into()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            host: "trafficwar-ch".into(),
            user: "root".into(),
            port: 22,
            container: "amnezia-openvpn-cloak".into(),
            auth: "key".into(),
            sni: default_sni(),
            password: String::new(),
            private_key: String::new(),
            key_passphrase: String::new(),
            proxy: proxy::ProxySettings::default(),
            apps: vec![],
            policy: None,
        }
    }
}

impl Settings {
    fn load(directory: &std::path::Path) -> Result<Self> {
        let encrypted = directory.join("settings.dpapi");
        let bytes = if encrypted.exists() {
            profile::dpapi(&fs::read(encrypted).map_err(|e| e.to_string())?, false)?
        } else if directory.join("settings.json").exists() {
            fs::read(directory.join("settings.json")).map_err(|e| e.to_string())?
        } else {
            return Ok(Self::default());
        };
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    }

    fn save(&self, directory: &std::path::Path) -> Result<()> {
        if let Some(policy) = &self.policy {
            policy.policy.validate(true)?;
        }
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let encrypted = profile::dpapi(&bytes, true)?;
        let mut temporary =
            tempfile::NamedTempFile::new_in(directory).map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut temporary, &encrypted).map_err(|e| e.to_string())?;
        temporary.as_file().sync_all().map_err(|e| e.to_string())?;
        temporary
            .persist(directory.join("settings.dpapi"))
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn saved_policy(&self) -> Result<routing::SavedPolicy> {
        if let Some(saved) = &self.policy {
            saved.policy.validate(true)?;
            routing::next_revision(&saved.revision)?;
            return Ok(saved.clone());
        }
        Ok(routing::SavedPolicy {
            revision: "0".into(),
            policy: routing::Policy::preset("apps", &self.apps)?,
        })
    }
}

struct Supervisor {
    stop: Arc<AtomicBool>,
    attempt: Arc<AtomicU64>,
    request: supervisor::Request,
    handle: Option<JoinHandle<()>>,
}

struct AppState {
    directory: PathBuf,
    operation: Arc<Mutex<()>>,
    tunnel: Arc<Mutex<Option<tunnel::Tunnel>>>,
    last_error: Arc<Mutex<Option<String>>>,
    supervisor: Arc<Mutex<Option<Supervisor>>>,
}

#[derive(Clone)]
struct RuntimeState {
    directory: PathBuf,
    operation: Arc<Mutex<()>>,
    tunnel: Arc<Mutex<Option<tunnel::Tunnel>>>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl AppState {
    fn runtime(&self) -> RuntimeState {
        RuntimeState {
            directory: self.directory.clone(),
            operation: self.operation.clone(),
            tunnel: self.tunnel.clone(),
            last_error: self.last_error.clone(),
        }
    }

    fn session_active(&self) -> Result<bool> {
        let has_tunnel = self.tunnel.lock().map_err(|e| e.to_string())?.is_some();
        if has_tunnel {
            return Ok(true);
        }
        Ok(self.supervisor.lock().map_err(|e| e.to_string())?.is_some())
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReconnectStatus {
    attempt: u64,
    unlimited: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    phase: String,
    message: String,
    profile_ready: bool,
    mode: String,
    apps: Vec<String>,
    traffic: Option<tunnel::TrafficStats>,
    proxy: Option<proxy::Endpoints>,
    policy: Option<tunnel::ActivePolicy>,
    reconnect: Option<ReconnectStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyView {
    saved: routing::SavedPolicy,
    active: Option<tunnel::ActivePolicy>,
    save_error: Option<String>,
}

impl RuntimeState {
    fn probe_tunnel(&self) -> supervisor::Probe {
        let failed = {
            let mut active = match self.tunnel.lock() {
                Ok(active) => active,
                Err(error) => {
                    return supervisor::Probe::Failed(format!("Tunnel state lock failed: {error}"))
                }
            };
            match active.as_mut() {
                None => return supervisor::Probe::Missing,
                Some(tunnel) => match tunnel.check() {
                    Ok(()) => return supervisor::Probe::Healthy,
                    Err(error) => (error, active.take()),
                },
            }
        };
        let (error, tunnel) = failed;
        if let Some(mut tunnel) = tunnel {
            if let Some(monitor) = tunnel.monitor.as_mut() {
                let _ = monitor.finish("error");
            }
            drop(tunnel);
        }
        supervisor::Probe::Failed(error)
    }

    fn take_session(&self) -> Option<tunnel::Tunnel> {
        self.tunnel.lock().ok().and_then(|mut active| active.take())
    }

    fn finish_error(&self, session: &mut tunnel::Tunnel) {
        if let Some(monitor) = session.monitor.as_mut() {
            let _ = monitor.finish("error");
        }
    }

    fn store_session(&self, session: tunnel::Tunnel) {
        if let Ok(mut active) = self.tunnel.lock() {
            *active = Some(session);
        }
    }

    fn set_error(&self, message: String) {
        if let Ok(mut error) = self.last_error.lock() {
            *error = Some(message);
        }
    }

    fn clear_error(&self) {
        if let Ok(mut error) = self.last_error.lock() {
            *error = None;
        }
    }

    fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|error| error.clone())
    }
}

impl supervisor::Host for RuntimeState {
    type Session = tunnel::Tunnel;

    fn probe(&self) -> supervisor::Probe {
        self.probe_tunnel()
    }

    fn take_session(&self) -> Option<Self::Session> {
        RuntimeState::take_session(self)
    }

    fn finish_error(&self, session: &mut Self::Session) {
        RuntimeState::finish_error(self, session);
    }

    fn store_session(&self, session: Self::Session) {
        RuntimeState::store_session(self, session);
    }

    fn connect(
        &self,
        request: &supervisor::Request,
        stop: &AtomicBool,
    ) -> std::result::Result<Self::Session, supervisor::ConnectError> {
        let _operation = loop {
            if stop.load(Ordering::SeqCst) {
                return Err(supervisor::ConnectError::Cancelled);
            }
            match self.operation.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(error)) => {
                    return Err(supervisor::ConnectError::Failed(error.to_string()))
                }
                Err(TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        if stop.load(Ordering::SeqCst) {
            return Err(supervisor::ConnectError::Cancelled);
        }
        let (profile, mode, policy, proxy_settings) =
            match load_connection_plan(&self.directory, request) {
                Ok(plan) => plan,
                Err(error) => return Err(supervisor::ConnectError::Failed(error)),
            };
        if stop.load(Ordering::SeqCst) {
            return Err(supervisor::ConnectError::Cancelled);
        }
        match tunnel::Tunnel::start(
            &profile,
            &mode,
            &request.apps,
            &proxy_settings,
            &policy,
            &self.directory,
            stop,
        ) {
            Ok(tunnel) => Ok(tunnel),
            Err(StartError::Cancelled) => Err(supervisor::ConnectError::Cancelled),
            Err(error) => Err(supervisor::ConnectError::Failed(error.message())),
        }
    }

    fn set_error(&self, message: String) {
        RuntimeState::set_error(self, message);
    }

    fn clear_error(&self) {
        RuntimeState::clear_error(self);
    }

    fn last_error(&self) -> Option<String> {
        RuntimeState::last_error(self)
    }
}

fn load_connection_plan(
    directory: &std::path::Path,
    request: &supervisor::Request,
) -> Result<(
    profile::Profile,
    String,
    routing::Policy,
    proxy::ProxySettings,
)> {
    let profile = profile::load(directory)?;
    if !profile_matches_settings(&profile, directory) {
        return Err("Fetch a profile for the currently selected SSH server first.".into());
    }
    let settings = Settings::load(directory)?;
    let (mode, policy) = connection_plan(&settings, &request.mode, &request.apps)?;
    Ok((profile, mode, policy, settings.proxy))
}

fn start_supervisor(state: &AppState, request: supervisor::Request) -> Result<()> {
    let mut slot = state.supervisor.lock().map_err(|e| e.to_string())?;
    if slot.is_some() {
        return Err("Reconnect support is already active.".into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let attempt = Arc::new(AtomicU64::new(0));
    let runtime = state.runtime();
    let thread_stop = stop.clone();
    let thread_attempt = attempt.clone();
    let thread_request = request.clone();
    let handle = std::thread::Builder::new()
        .name("cloaklink-reconnect".into())
        .spawn(move || {
            supervisor::run(
                runtime,
                thread_request,
                thread_stop,
                thread_attempt,
                supervisor::Timing::default(),
            );
        })
        .map_err(|e| e.to_string())?;
    *slot = Some(Supervisor {
        stop,
        attempt,
        request,
        handle: Some(handle),
    });
    Ok(())
}

fn supervisor_status(state: &AppState) -> Result<Option<(supervisor::Request, u64)>> {
    let slot = state.supervisor.lock().map_err(|e| e.to_string())?;
    Ok(slot.as_ref().map(|supervisor| {
        (
            supervisor.request.clone(),
            supervisor.attempt.load(Ordering::SeqCst),
        )
    }))
}

#[tauri::command]
fn get_policy(state: tauri::State<AppState>) -> Result<PolicyView> {
    get_status(&state)?;
    let saved = Settings::load(&state.directory)?.saved_policy()?;
    let active = state
        .tunnel
        .lock()
        .map_err(|e| e.to_string())?
        .as_ref()
        .map(tunnel::Tunnel::policy);
    Ok(PolicyView {
        saved,
        active,
        save_error: None,
    })
}

#[tauri::command]
fn save_policy(
    policy: routing::Policy,
    base_revision: String,
    state: tauri::State<AppState>,
) -> Result<PolicyView> {
    let _operation = state
        .operation
        .try_lock()
        .map_err(|_| "Another operation is running.")?;
    if state.session_active()? {
        return Err(
            "Disconnect or stop reconnecting before changing saved rules; use apply_policy while connected.".into(),
        );
    }
    let mut settings = Settings::load(&state.directory)?;
    let saved = settings.saved_policy()?.replace(&base_revision, policy)?;
    settings.policy = Some(saved.clone());
    settings.save(&state.directory)?;
    Ok(PolicyView {
        saved,
        active: None,
        save_error: None,
    })
}

#[tauri::command]
async fn apply_policy<R: tauri::Runtime>(
    policy: routing::Policy,
    session: String,
    base_revision: String,
    save_revision: Option<String>,
    app: tauri::AppHandle<R>,
) -> Result<PolicyView> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let _operation = state
            .operation
            .try_lock()
            .map_err(|_| "Another operation is running.")?;
        let mut settings = Settings::load(&state.directory)?;
        let saved = settings.saved_policy()?;
        let candidate = save_revision
            .as_ref()
            .map(|revision| saved.replace(revision, policy.clone()))
            .transpose()?;
        let mut active = state.tunnel.lock().map_err(|e| e.to_string())?;
        let tunnel = active
            .as_mut()
            .ok_or("Connect before applying a live policy.")?;
        let applied = tunnel.apply_policy(&session, &base_revision, policy)?;
        let mut view = PolicyView {
            saved,
            active: Some(applied),
            save_error: None,
        };
        if let Some(candidate) = candidate {
            settings.policy = Some(candidate.clone());
            match settings.save(&state.directory) {
                Ok(()) => view.saved = candidate,
                Err(error) => {
                    view.save_error = Some(format!("Policy is active, but not saved: {error}"))
                }
            }
        }
        Ok(view)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn load_settings(state: tauri::State<AppState>) -> Result<Settings> {
    Settings::load(&state.directory)
}

#[tauri::command]
async fn lan_interfaces() -> Result<Vec<proxy::LanInterface>> {
    tauri::async_runtime::spawn_blocking(proxy::interfaces)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn change_proxy_interface(address: String, app: tauri::AppHandle) -> Result<Status> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let _operation = state
            .operation
            .try_lock()
            .map_err(|_| "Another operation is running.")?;
        let proxy_mode_session = {
            let active = state.tunnel.lock().map_err(|e| e.to_string())?;
            match active.as_ref() {
                Some(tunnel) if tunnel.mode == "proxy" => true,
                Some(_) => false,
                None => {
                    supervisor_status(&state)?.is_some_and(|(request, _)| request.mode == "proxy")
                }
            }
        };
        if proxy_mode_session {
            return Err("Disconnect before changing proxy settings in Proxy mode.".into());
        }
        let mut settings = Settings::load(&state.directory)?;
        settings.proxy.address = address;
        let mut active = state.tunnel.lock().map_err(|e| e.to_string())?;
        let tunnel = active
            .as_mut()
            .ok_or("Connect before applying a live adapter change.")?;
        tunnel.change_proxy_interface(&settings.proxy)?;
        settings
            .save(&state.directory)
            .map_err(|e| format!("Adapter changed, but could not save the selection: {e}"))?;
        drop(active);
        get_status(&state)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn save_settings(mut settings: Settings, state: tauri::State<AppState>) -> Result<()> {
    profile::validate(&settings)?;
    settings.proxy.validate()?;
    let _operation = state
        .operation
        .try_lock()
        .map_err(|_| "Another operation is running.")?;
    if state.session_active()? {
        return Err("Disconnect before changing server or proxy settings.".into());
    }
    // Older form payloads must not erase independently managed routing selections.
    let saved = Settings::load(&state.directory)?;
    settings.apps = saved.apps;
    settings.policy = saved.policy;
    settings.save(&state.directory)
}

#[tauri::command]
fn save_apps(apps: Vec<String>, state: tauri::State<AppState>) -> Result<()> {
    let _operation = state
        .operation
        .try_lock()
        .map_err(|_| "Another operation is running.")?;
    if state.session_active()? {
        return Err("Disconnect before changing selected applications.".into());
    }
    let mut settings = Settings::load(&state.directory)?;
    if settings.policy.is_none() {
        settings.policy = Some(
            settings
                .saved_policy()?
                .replace("0", routing::Policy::preset("apps", &apps)?)?,
        );
    }
    settings.apps = apps;
    settings.save(&state.directory)
}

#[tauri::command]
async fn inspect_server(settings: Settings) -> Result<profile::Metadata> {
    tauri::async_runtime::spawn_blocking(move || profile::inspect(&settings))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn provision(
    settings: Settings,
    allow_create: bool,
    app: tauri::AppHandle,
) -> Result<profile::Metadata> {
    if !allow_create {
        return Err("Certificate creation must be explicitly approved.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let _operation = state
            .operation
            .try_lock()
            .map_err(|_| "Another operation is running.")?;
        if state.session_active()? {
            return Err("Disconnect before fetching a profile.".into());
        }
        profile::provision(&settings, &state.directory)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn connection_plan(
    settings: &Settings,
    mode: &str,
    apps: &[String],
) -> Result<(String, routing::Policy)> {
    match mode {
        "vpn" => Ok(("system".into(), routing::Policy::preset("system", apps)?)),
        "proxy" => Ok(("proxy".into(), settings.saved_policy()?.policy)),
        "policy" => Ok(("policy".into(), settings.saved_policy()?.policy)),
        "apps" | "system" => Ok((mode.into(), routing::Policy::preset(mode, apps)?)),
        _ => Err("Unknown routing mode.".into()),
    }
}

#[tauri::command]
async fn connect<R: tauri::Runtime>(
    mode: String,
    apps: Vec<String>,
    app: tauri::AppHandle<R>,
) -> Result<Status> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let _operation = state
            .operation
            .try_lock()
            .map_err(|_| "Another operation is running.")?;
        if state.session_active()? {
            return Err(
                "Already connected or reconnecting. Stop or disconnect before changing routing."
                    .into(),
            );
        }
        *state.last_error.lock().map_err(|e| e.to_string())? = None;
        let profile = match profile::load(&state.directory) {
            Ok(profile) => profile,
            Err(error) => {
                *state.last_error.lock().map_err(|e| e.to_string())? = Some(error.clone());
                return Err(error);
            }
        };
        if !profile_matches_settings(&profile, &state.directory) {
            let error = "Fetch a profile for the currently selected SSH server first.".to_string();
            *state.last_error.lock().map_err(|e| e.to_string())? = Some(error.clone());
            return Err(error);
        }
        let settings = match Settings::load(&state.directory) {
            Ok(settings) => settings,
            Err(error) => {
                *state.last_error.lock().map_err(|e| e.to_string())? = Some(error.clone());
                return Err(error);
            }
        };
        let (canonical_mode, policy) = match connection_plan(&settings, &mode, &apps) {
            Ok(plan) => plan,
            Err(error) => {
                *state.last_error.lock().map_err(|e| e.to_string())? = Some(error.clone());
                return Err(error);
            }
        };
        let request = supervisor::Request {
            mode: canonical_mode.clone(),
            apps: if matches!(canonical_mode.as_str(), "proxy" | "policy") {
                vec![]
            } else {
                apps
            },
        };
        let stop = AtomicBool::new(false);
        match tunnel::Tunnel::start(
            &profile,
            &canonical_mode,
            &request.apps,
            &settings.proxy,
            &policy,
            &state.directory,
            &stop,
        ) {
            Ok(tunnel) => {
                *state.tunnel.lock().map_err(|e| e.to_string())? = Some(tunnel);
                if let Err(error) = start_supervisor(&state, request) {
                    let runtime = state.runtime();
                    if let Some(mut tunnel) = runtime.take_session() {
                        runtime.finish_error(&mut tunnel);
                        drop(tunnel);
                    }
                    *state.last_error.lock().map_err(|e| e.to_string())? = Some(error.clone());
                    return Err(error);
                }
                *state.last_error.lock().map_err(|e| e.to_string())? = None;
            }
            Err(StartError::Config(error)) => {
                *state.last_error.lock().map_err(|e| e.to_string())? = Some(error.clone());
                return Err(error);
            }
            Err(StartError::Retryable(error)) => {
                *state.last_error.lock().map_err(|e| e.to_string())? = Some(format!(
                    "Connection failed: {error}. Reconnecting (attempt 1)…"
                ));
                start_supervisor(&state, request)?;
            }
            Err(StartError::Cancelled) => {
                return Err("Connection attempt was cancelled.".into());
            }
        }
        get_status(&state)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn disconnect<R: tauri::Runtime>(app: tauri::AppHandle<R>) -> Result<Status> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        // Stop first without blocking on setup: a reconnect attempt may currently hold `operation`.
        let handle = {
            let mut slot = state.supervisor.lock().map_err(|e| e.to_string())?;
            if let Some(supervisor) = slot.as_mut() {
                supervisor.stop.store(true, Ordering::SeqCst);
                supervisor.handle.take()
            } else {
                None
            }
        };
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        let _operation = state
            .operation
            .try_lock()
            .map_err(|_| "Connection setup is still running. Wait for it to finish or time out.")?;
        {
            let mut slot = state.supervisor.lock().map_err(|e| e.to_string())?;
            slot.take();
        }
        let tunnel_to_drop = {
            let mut active = state.tunnel.lock().map_err(|e| e.to_string())?;
            active.take()
        };
        let saved = if let Some(mut tunnel) = tunnel_to_drop {
            let outcome = if tunnel.check().is_ok() {
                "completed"
            } else {
                "error"
            };
            let saved = tunnel
                .monitor
                .as_mut()
                .map_or(Ok(()), |monitor| monitor.finish(outcome));
            drop(tunnel);
            saved
        } else {
            Ok(())
        };
        saved.map_err(|e| format!("Disconnected, but history could not be saved: {e}"))?;
        *state.last_error.lock().map_err(|e| e.to_string())? = None;
        get_status(&state)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn profile_matches_settings(profile: &profile::Profile, directory: &std::path::Path) -> bool {
    let Ok(settings) = Settings::load(directory) else {
        return false;
    };
    profile.host == settings.host
        && profile.user == settings.user
        && profile.port == settings.port
        && profile.metadata.container == settings.container
        && profile.metadata.sni == settings.sni
}

fn get_status(state: &AppState) -> Result<Status> {
    let runtime = state.runtime();
    let probe = runtime.probe_tunnel();
    let profile_ready = profile::load(&state.directory)
        .is_ok_and(|p| profile_matches_settings(&p, &state.directory));
    if matches!(probe, supervisor::Probe::Healthy) {
        let active = state.tunnel.lock().map_err(|e| e.to_string())?;
        if let Some(tunnel) = active.as_ref() {
            let policy = tunnel.policy();
            let message = if !policy.confirmed {
                "VPN is connected, but live policy state is unknown. Reconnect before editing rules."
                    .to_string()
            } else if let Some(error) = tunnel.proxy_error.clone() {
                error
            } else if tunnel.mode == "proxy" {
                "Proxy mode is active. LAN proxy connections follow your rules; changes apply to new connections."
                    .to_string()
            } else if tunnel.mode == "policy" {
                "Proxy mode is active. Matching traffic follows your rules; changes apply to new connections."
                    .to_string()
            } else if tunnel.mode == "apps" {
                "VPN mode is active. Selected applications use the tunnel; local network stays local."
                    .to_string()
            } else {
                "VPN mode is active. All internet traffic uses the tunnel; local network stays local."
                    .to_string()
            };
            let reconnect = supervisor_status(state)?.map(|(_, attempt)| ReconnectStatus {
                attempt,
                unlimited: true,
            });
            return Ok(Status {
                phase: "connected".into(),
                message,
                profile_ready,
                mode: tunnel.mode.clone(),
                apps: tunnel.apps.clone(),
                traffic: Some(tunnel.traffic()),
                proxy: tunnel.proxy.clone(),
                policy: Some(policy),
                reconnect,
            });
        }
    }
    let supervisor_info = supervisor_status(state)?;
    if let Some((request, attempt)) = supervisor_info {
        if let supervisor::Probe::Failed(error) = &probe {
            let mut last_error = state.last_error.lock().map_err(|e| e.to_string())?;
            if last_error.as_deref().is_none_or(|text| {
                !text.contains("Reconnecting") && !text.starts_with("Connection lost")
            }) {
                *last_error = Some(format!("Connection lost: {error}"));
            }
        }
        let message = state
            .last_error
            .lock()
            .map_err(|e| e.to_string())?
            .clone()
            .unwrap_or_else(|| format!("Reconnecting automatically (attempt {attempt})…"));
        return Ok(Status {
            phase: "reconnecting".into(),
            message,
            profile_ready,
            mode: request.mode,
            apps: request.apps,
            traffic: None,
            proxy: None,
            policy: None,
            reconnect: Some(ReconnectStatus {
                attempt,
                unlimited: true,
            }),
        });
    }
    if let supervisor::Probe::Failed(error) = probe {
        *state.last_error.lock().map_err(|e| e.to_string())? = Some(error);
    }
    let error = state.last_error.lock().map_err(|e| e.to_string())?;
    Ok(Status {
        phase: if error.is_some() {
            "error"
        } else {
            "disconnected"
        }
        .into(),
        message: error
            .clone()
            .unwrap_or_else(|| "Choose VPN mode or Proxy mode, then connect.".into()),
        profile_ready,
        mode: "apps".into(),
        apps: vec![],
        traffic: None,
        proxy: None,
        policy: None,
        reconnect: None,
    })
}

#[tauri::command]
fn status(state: tauri::State<AppState>) -> Result<Status> {
    get_status(&state)
}

#[tauri::command]
fn traffic_history(state: tauri::State<AppState>) -> Result<telemetry::View> {
    let active = state.tunnel.lock().map_err(|e| e.to_string())?;
    if let Some(monitor) = active.as_ref().and_then(|t| t.monitor.as_ref()) {
        return Ok(monitor.view.clone());
    }
    telemetry::load(&state.directory)
}

#[tauri::command]
fn clear_traffic_history(state: tauri::State<AppState>) -> Result<()> {
    let _operation = state
        .operation
        .try_lock()
        .map_err(|_| "Another operation is running.")?;
    if state.session_active()? {
        return Err("Disconnect or stop reconnecting before clearing history.".into());
    }
    let path = state.directory.join("traffic-history.dpapi");
    if path.exists() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn pick_apps() -> Result<Vec<String>> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Applications to tunnel")
            .add_filter("Windows applications", &["exe"])
            .pick_files()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_focus();
            }
        }))
        .setup(|app| {
            let directory = app.path().app_local_data_dir()?;
            fs::create_dir_all(&directory)?;
            for entry in fs::read_dir(&directory)?.flatten() {
                if entry.file_name().to_string_lossy().starts_with("session-")
                    && entry.file_type()?.is_dir()
                {
                    fs::remove_dir_all(entry.path())?;
                }
            }
            app.manage(AppState {
                directory,
                operation: Arc::new(Mutex::new(())),
                tunnel: Arc::new(Mutex::new(None)),
                last_error: Arc::new(Mutex::new(None)),
                supervisor: Arc::new(Mutex::new(None)),
            });
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let _ = get_status(&handle.state::<AppState>());
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            load_settings,
            save_settings,
            save_apps,
            get_policy,
            save_policy,
            apply_policy,
            processes::list_processes,
            inspect_server,
            provision,
            connect,
            disconnect,
            status,
            traffic_history,
            clear_traffic_history,
            pick_apps,
            lan_interfaces,
            change_proxy_interface
        ])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                let state = app.state::<AppState>();
                let supervisor = {
                    let mut slot = match state.supervisor.lock() {
                        Ok(slot) => slot,
                        Err(_) => return,
                    };
                    slot.take()
                };
                if let Some(mut supervisor) = supervisor {
                    supervisor.stop.store(true, Ordering::SeqCst);
                    if let Some(handle) = supervisor.handle.take() {
                        let _ = handle.join();
                    }
                }
                let active = state
                    .tunnel
                    .lock()
                    .ok()
                    .and_then(|mut active| active.take());
                if let Some(mut tunnel) = active {
                    let outcome = if tunnel.check().is_ok() {
                        "completed"
                    } else {
                        "error"
                    };
                    if let Some(monitor) = tunnel.monitor.as_mut() {
                        let _ = monitor.finish(outcome);
                    }
                    drop(tunnel);
                }
            }
        }),
        Err(error) => {
            rfd::MessageDialog::new()
                .set_title("CloakLink could not start")
                .set_description(error.to_string())
                .set_level(rfd::MessageLevel::Error)
                .show();
        }
    }
}

#[cfg(test)]
mod policy_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_top_level_modes_map_to_vpn_presets_and_saved_proxy_policy() {
        let directory = tempfile::tempdir().unwrap();
        let mut settings = Settings {
            apps: vec![r"C:\Apps\browser.exe".into()],
            ..Default::default()
        };
        let (mode, policy) = connection_plan(&settings, "vpn", &[]).unwrap();
        assert_eq!(mode, "system");
        assert_eq!(policy.default, routing::Route::Vpn);
        assert!(policy.rules.is_empty());
        let (mode, policy) = connection_plan(&settings, "proxy", &[]).unwrap();
        assert_eq!(mode, "proxy");
        assert_eq!(policy.default, routing::Route::Direct);
        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].r#match.exe, settings.apps.first().cloned());
        let saved = routing::Policy {
            default: routing::Route::Vpn,
            rules: vec![routing::Rule {
                id: "pass-domain".into(),
                enabled: true,
                route: routing::Route::Direct,
                r#match: routing::Match {
                    domain: Some("example.com".into()),
                    ..Default::default()
                },
            }],
        };
        settings.policy = Some(routing::SavedPolicy {
            revision: "0".into(),
            policy: saved.clone(),
        });
        let (mode, policy) = connection_plan(&settings, "proxy", &[]).unwrap();
        assert_eq!(mode, "proxy");
        assert_eq!(policy, saved);
        settings.save(directory.path()).unwrap();
    }

    #[test]
    fn legacy_settings_load_and_credentials_are_saved_encrypted() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("settings.json"),
            br#"{"host":"legacy-alias","user":"device-user","port":2222,"container":"legacy-container","auth":"key"}"#,
        )
        .unwrap();
        let mut settings = Settings::load(directory.path()).unwrap();
        assert_eq!(settings.host, "legacy-alias");
        assert_eq!(settings.port, 2222);
        assert!(!settings.proxy.enabled);
        assert!(settings.apps.is_empty());
        settings.apps = vec![
            r"C:\Apps\steam.exe".into(),
            r"D:\Tools\curl.exe".into(),
            r"C:\Browser\browser.exe".into(),
        ];
        settings.proxy.username = "proxy-user".into();
        settings.proxy.password = "proxy-secret-to-encrypt".into();
        settings.password = "ssh-password-to-encrypt".into();
        settings.private_key = "private-key-to-encrypt\nwith-multiple-lines\n".into();
        settings.key_passphrase = "key-passphrase-to-encrypt".into();
        settings.save(directory.path()).unwrap();
        let loaded = Settings::load(directory.path()).unwrap();
        assert_eq!(loaded.apps, settings.apps);
        assert_eq!(loaded.proxy.username, "proxy-user");
        assert_eq!(loaded.proxy.password, "proxy-secret-to-encrypt");
        assert_eq!(loaded.password, settings.password);
        assert_eq!(loaded.private_key, settings.private_key);
        assert_eq!(loaded.key_passphrase, settings.key_passphrase);
        for entry in fs::read_dir(directory.path()).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes
                .windows(settings.proxy.password.len())
                .any(|part| part == settings.proxy.password.as_bytes()));
            assert!(!bytes
                .windows(settings.password.len())
                .any(|part| part == settings.password.as_bytes()));
            for secret in [&settings.private_key, &settings.key_passphrase] {
                assert!(!bytes
                    .windows(secret.len())
                    .any(|part| part == secret.as_bytes()));
            }
        }
        settings.apps.remove(1);
        settings.save(directory.path()).unwrap();
        assert_eq!(
            Settings::load(directory.path()).unwrap().apps,
            vec![r"C:\Apps\steam.exe", r"C:\Browser\browser.exe"]
        );
        settings.apps.clear();
        settings.save(directory.path()).unwrap();
        assert!(Settings::load(directory.path()).unwrap().apps.is_empty());
    }
}
