use super::*;
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};

fn app(
    directory: &std::path::Path,
) -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = mock_builder()
        .manage(AppState {
            directory: directory.to_owned(),
            operation: Arc::new(Mutex::new(())),
            tunnel: Arc::new(Mutex::new(None)),
            last_error: Arc::new(Mutex::new(None)),
            supervisor: Arc::new(Mutex::new(None)),
        })
        .invoke_handler(tauri::generate_handler![
            get_policy,
            save_policy,
            apply_policy,
            save_settings,
            save_apps,
            connect,
            disconnect,
            processes::list_processes,
            traffic_history,
            status
        ])
        .build(mock_context(noop_assets()))
        .unwrap();
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .unwrap();
    (app, window)
}

fn invoke(
    window: &tauri::WebviewWindow<MockRuntime>,
    cmd: &str,
    body: Value,
) -> std::result::Result<Value, Value> {
    tauri::test::get_ipc_response(
        window,
        tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: "http://tauri.localhost".parse().unwrap(),
            body: tauri::ipc::InvokeBody::Json(body),
            headers: Default::default(),
            invoke_key: tauri::test::INVOKE_KEY.into(),
        },
    )
    .map(|response| response.deserialize().unwrap())
}

#[test]
fn policy_ipc_migrates_preserves_and_revision_checks_encrypted_rules() {
    let directory = tempfile::tempdir().unwrap();
    let settings = Settings {
        apps: vec![
            r"C:\Apps\browser.exe".into(),
            r"D:\Tools\transfer.exe".into(),
        ],
        ..Default::default()
    };
    settings.save(directory.path()).unwrap();
    let (owner, window) = app(directory.path());
    let initial = invoke(&window, "get_policy", json!({})).unwrap();
    assert_eq!(initial["saved"]["revision"], "0");
    assert_eq!(initial["saved"]["policy"]["default"], "direct");
    assert_eq!(
        initial["saved"]["policy"]["rules"][1]["match"]["exe"],
        settings.apps[1]
    );
    let policy = json!({"default":"vpn","rules":[
        {"id":"private-service","route":"direct","match":{"exe":settings.apps[0],"wildcard":"*.BÜCHER.Example."}},
        {"id":"disabled-ip","enabled":false,"route":"vpn","match":{"ipCidr":"203.0.113.9/32"}}
    ]});
    let saved = invoke(
        &window,
        "save_policy",
        json!({"baseRevision":"0","policy":policy}),
    )
    .unwrap();
    assert_eq!(saved["saved"]["revision"], "1");
    assert_eq!(saved["saved"]["policy"]["rules"][0]["enabled"], true);
    let bytes = fs::read(directory.path().join("settings.dpapi")).unwrap();
    assert!(!bytes
        .windows(b"private-service".len())
        .any(|part| part == b"private-service"));
    assert!(invoke(
        &window,
        "save_policy",
        json!({"baseRevision":"0","policy":policy})
    )
    .is_err());
    assert_eq!(
        fs::read(directory.path().join("settings.dpapi")).unwrap(),
        bytes
    );
    // The unchanged frontend doesn't include a policy in its settings form payload.
    let mut form = serde_json::to_value(Settings::default()).unwrap();
    form.as_object_mut().unwrap().remove("policy");
    invoke(&window, "save_settings", json!({"settings":form})).unwrap();
    invoke(
        &window,
        "save_apps",
        json!({"apps":[r"D:\Other\other.exe"]}),
    )
    .unwrap();
    drop(window);
    drop(owner);
    let (_owner, window) = app(directory.path());
    assert_eq!(
        invoke(&window, "get_policy", json!({})).unwrap()["saved"],
        saved["saved"]
    );
    assert_eq!(
        Settings::load(directory.path()).unwrap().apps,
        vec![r"D:\Other\other.exe"]
    );
}

#[test]
fn policy_ipc_rejects_invalid_or_process_persistent_rules_without_writing() {
    let directory = tempfile::tempdir().unwrap();
    let (_owner, window) = app(directory.path());
    for condition in [
        json!({}),
        json!({"exe":"relative.exe"}),
        json!({"domain":"https://example.com/path"}),
        json!({"wildcard":"foo.*.example.com"}),
        json!({"wildcard":"*.*.example.com"}),
        json!({"domain":"example.com","wildcard":"*.example.com"}),
        json!({"ipCidr":"192.0.2.1/33"}),
        json!({"ipCidr":"192.0.2.1/01"}),
        json!({"ipCidr":"2001:db8::/129"}),
        json!({"unknown":"example.com"}),
        json!({"process":{"pid":12345,"birth":"134067744000000001"}}),
    ] {
        let result = invoke(
            &window,
            "save_policy",
            json!({"baseRevision":"0","policy":{
                "default":"direct","rules":[{"id":"bad","enabled":false,"route":"vpn","match":condition}]
            }}),
        );
        assert!(result.is_err(), "accepted {condition}");
        assert!(!directory.path().join("settings.dpapi").exists());
    }
    let state = _owner.state::<AppState>();
    let _guard = state.operation.lock().unwrap();
    assert!(invoke(
        &window,
        "save_policy",
        json!({"baseRevision":"0","policy":{"default":"direct","rules":[]}})
    )
    .is_err());
}

#[test]
fn policy_and_settings_commands_reject_while_reconnecting() {
    let directory = tempfile::tempdir().unwrap();
    Settings::default().save(directory.path()).unwrap();
    let (owner, window) = app(directory.path());
    let state = owner.state::<AppState>();
    *state.supervisor.lock().unwrap() = Some(Supervisor {
        stop: Arc::new(AtomicBool::new(false)),
        attempt: Arc::new(AtomicU64::new(3)),
        request: supervisor::Request {
            mode: "proxy".into(),
            apps: vec![],
        },
        handle: None,
    });
    assert!(invoke(
        &window,
        "save_policy",
        json!({"baseRevision":"0","policy":{"default":"direct","rules":[]}})
    )
    .is_err());
    assert!(invoke(
        &window,
        "save_settings",
        json!({"settings": serde_json::to_value(Settings::default()).unwrap()})
    )
    .is_err());
    assert!(invoke(&window, "save_apps", json!({"apps":[r"C:\Apps\app.exe"]})).is_err());
    let status = invoke(&window, "status", json!({})).unwrap();
    assert_eq!(status["phase"], "reconnecting");
    assert_eq!(status["mode"], "proxy");
    assert_eq!(status["reconnect"]["attempt"], 3);
    assert_eq!(status["reconnect"]["unlimited"], true);
    state.supervisor.lock().unwrap().take();
    assert!(invoke(
        &window,
        "save_policy",
        json!({"baseRevision":"0","policy":{"default":"direct","rules":[]}})
    )
    .is_ok());
}

// Explicit opt-in: runs real TUN/Cloak/OpenVPN through Tauri's command dispatcher,
// with only the window runtime mocked. No production settings/history are written.
#[test]
#[ignore = "Requires elevation, a saved matching profile, Internet and exclusive use of CloakLink adapters"]
fn policy_backend_real_tun() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::{Child, ChildStdout, Stdio};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let ps = |script: &str| {
        String::from_utf8(
            profile::output(
                profile::command("powershell.exe").args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    script,
                ]),
                &[],
                30,
            )
            .unwrap(),
        )
        .unwrap()
        .trim()
        .to_owned()
    };
    assert_eq!(
        ps("@(Get-NetAdapter | Where-Object {$_.Name -like 'CloakLink*'}).Count"),
        "0"
    );
    let routes_script = "Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric | ConvertTo-Json -Compress";
    let before_routes = ps(routes_script);
    let real =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("local.cloaklink.desktop");
    let protected: Vec<_> = [
        real.join("settings.dpapi"),
        real.join("profile.dpapi"),
        root.join("tools/sing-box.exe"),
    ]
    .into_iter()
    .map(|path| {
        let bytes = fs::read(&path).unwrap();
        (path, bytes)
    })
    .collect();
    let parent = tempfile::tempdir().unwrap();
    let directory = profile::secure_temp(parent.path()).unwrap();
    fs::copy(
        real.join("profile.dpapi"),
        directory.path().join("profile.dpapi"),
    )
    .unwrap();
    let mut settings = Settings::load(&real).unwrap();
    settings.proxy.enabled = false;
    settings.policy = None;
    settings.apps.clear();
    settings.save(directory.path()).unwrap();
    let (owner, window) = app(directory.path());
    struct Worker {
        child: Child,
        stdout: BufReader<ChildStdout>,
        identity: Value,
    }
    impl Worker {
        fn new(script: &std::path::Path) -> Self {
            let mut child = profile::command("python.exe")
                .args(["-u"])
                .arg(script)
                .arg("--client")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            Self {
                child,
                stdout,
                identity: serde_json::from_str(&line).unwrap(),
            }
        }
        fn request(&mut self, request: Value) -> Value {
            writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
            let mut line = String::new();
            self.stdout.read_line(&mut line).unwrap();
            let result: Value = serde_json::from_str(&line).unwrap();
            assert!(result.get("error").is_none(), "worker: {result}");
            result
        }
    }
    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let script = root.join("engine/test_tun.py");
    let mut a = Worker::new(&script);
    let mut b = Worker::new(&script);
    let inventory = invoke(&window, "list_processes", json!({})).unwrap();
    for worker in [&a, &b] {
        let process = inventory
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["pid"] == worker.identity["pid"])
            .unwrap();
        assert_eq!(process["birth"], worker.identity["birth"]);
        assert_eq!(
            process["path"].as_str().unwrap().to_lowercase(),
            worker.identity["exe"].as_str().unwrap().to_lowercase()
        );
    }
    let direct = a.request(json!({}))["ip"].clone();
    let initial = json!({"default":"direct","rules":[]});
    invoke(
        &window,
        "save_policy",
        json!({"baseRevision":"0","policy":initial}),
    )
    .unwrap();
    let connected = invoke(&window, "connect", json!({"mode":"policy","apps":[]})).unwrap();
    assert_eq!(connected["policy"]["revision"], "1");
    assert_eq!(connected["policy"]["confirmed"], true);
    let session = connected["policy"]["session"].clone();
    assert_eq!(a.request(json!({"hold":true}))["ip"], direct);
    let pids_script = format!("Get-CimInstance Win32_Process | Where-Object {{$_.ParentProcessId -eq {} -and $_.Name -in 'ck-client.exe','openvpn.exe','cloaklink-engine.exe'}} | Sort-Object Name | Select-Object Name,ProcessId | ConvertTo-Json -Compress", std::process::id());
    let pids = ps(&pids_script);
    assert_eq!(
        serde_json::from_str::<Value>(&pids)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let pid_policy = json!({"default":"direct","rules":[{"id":"only-a","route":"vpn","match":{
        "process":{"pid":a.identity["pid"],"birth":a.identity["birth"]}
    }}]});
    let applied = invoke(
        &window,
        "apply_policy",
        json!({"session":session,"baseRevision":"1","policy":pid_policy}),
    )
    .unwrap();
    assert_eq!(applied["active"]["revision"], "2");
    assert_eq!(applied["saved"]["revision"], "1");
    let vpn = a.request(json!({}))["ip"].clone();
    assert_ne!(vpn, direct);
    assert_eq!(b.request(json!({}))["ip"], direct);
    assert_eq!(a.request(json!("existing"))["ip"], direct);
    println!(
        "PID via Tauri dispatch: A VPN={vpn}, B Direct={direct}; pre-existing A remains Direct"
    );
    assert_eq!(a.request(json!({"hold":true}))["ip"], vpn);
    assert_eq!(b.request(json!({"hold":true}))["ip"], direct);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    invoke(&window, "status", json!({})).unwrap();
    let live = invoke(&window, "traffic_history", json!({})).unwrap();
    let flows = live["connections"].as_array().unwrap();
    for (worker, route, rule_id) in [(&a, "vpn", "only-a"), (&b, "direct", "")] {
        assert!(
            flows.iter().any(|flow| flow["origin"] == "pc"
                && flow["metadata"]["processID"] == worker.identity["pid"]
                && flow["metadata"]["processBirth"] == worker.identity["birth"]
                && flow["metadata"]["cloaklink"]["revision"] == "2"
                && flow["metadata"]["cloaklink"]["route"] == route
                && flow["metadata"]["cloaklink"]["ruleId"] == rule_id),
            "{live}"
        );
    }
    println!("Native process inventory matches independent worker identities; live Tauri telemetry exposes VPN and Direct PID/birth/revision/rule provenance");
    for bad in [
        json!({"session":session,"baseRevision":"1","policy":initial}),
        json!({"session":session,"baseRevision":"2","saveRevision":"1","policy":pid_policy}),
        json!({"session":session,"baseRevision":"2","policy":{"default":"vpn","rules":[{"id":"bad","route":"direct","match":{"wildcard":"x.*.com"}}]}}),
    ] {
        assert!(invoke(&window, "apply_policy", bad).is_err());
    }
    assert_eq!(
        invoke(&window, "get_policy", json!({})).unwrap()["active"]["revision"],
        "2"
    );
    assert_eq!(a.request(json!({}))["ip"], vpn);
    let persistent = json!({"default":"direct","rules":[{"id":"all-python","route":"vpn","match":{"exe":a.identity["exe"]}}]});
    let saved = invoke(
        &window,
        "apply_policy",
        json!({"session":session,"baseRevision":"2","saveRevision":"1","policy":persistent}),
    )
    .unwrap();
    assert_eq!(saved["saved"]["revision"], "2");
    assert_eq!(b.request(json!({}))["ip"], vpn);
    let saved_bytes = fs::read(directory.path().join("settings.dpapi")).unwrap();
    let locked = fs::OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(directory.path().join("settings.dpapi"))
        .unwrap();
    let partial = invoke(
        &window,
        "apply_policy",
        json!({"session":session,"baseRevision":"3","saveRevision":"2","policy":initial}),
    )
    .unwrap();
    assert_eq!(partial["active"]["revision"], "4");
    assert_eq!(partial["active"]["confirmed"], true);
    assert_eq!(partial["saved"]["revision"], "2");
    assert!(partial["saveError"]
        .as_str()
        .unwrap()
        .contains("active, but not saved"));
    assert_eq!(
        fs::read(directory.path().join("settings.dpapi")).unwrap(),
        saved_bytes
    );
    assert_eq!(a.request(json!({}))["ip"], direct);
    assert_eq!(b.request(json!({}))["ip"], direct);
    drop(locked);
    assert_eq!(ps(&pids_script), pids);
    println!("Stale/invalid/PID-save rejected; acknowledged EXE policy persisted; locked-file failure active, not saved; all component PIDs unchanged");
    invoke(&window, "disconnect", json!({})).unwrap();
    let restored = invoke(&window, "connect", json!({"mode":"policy","apps":[]})).unwrap();
    assert_eq!(restored["policy"]["revision"], "1");
    assert_ne!(restored["policy"]["session"], session);
    assert_eq!(restored["policy"]["policy"], saved["saved"]["policy"]);
    assert_eq!(a.request(json!({}))["ip"], vpn);
    assert_eq!(b.request(json!({}))["ip"], vpn);
    assert!(invoke(
        &window,
        "apply_policy",
        json!({"session":session,"baseRevision":"1","policy":initial})
    )
    .is_err());
    invoke(&window, "disconnect", json!({})).unwrap();
    for (mode, apps) in [
        ("system", vec![]),
        ("apps", vec![a.identity["exe"].clone()]),
    ] {
        let legacy = invoke(&window, "connect", json!({"mode":mode,"apps":apps})).unwrap();
        assert_eq!(legacy["policy"]["confirmed"], true);
        assert_eq!(a.request(json!({}))["ip"], vpn);
        let curl = profile::output(
            profile::command("C:\\Windows\\System32\\curl.exe").args([
                "--noproxy",
                "*",
                "--silent",
                "--fail",
                "--max-time",
                "20",
                "https://1.1.1.1/cdn-cgi/trace",
            ]),
            &[],
            25,
        )
        .unwrap();
        let text = String::from_utf8(curl).unwrap();
        let ip = text.lines().find_map(|s| s.strip_prefix("ip=")).unwrap();
        assert_eq!(
            ip,
            if mode == "system" {
                vpn.as_str().unwrap()
            } else {
                direct.as_str().unwrap()
            }
        );
        invoke(&window, "disconnect", json!({})).unwrap();
    }
    assert_eq!(
        invoke(&window, "get_policy", json!({})).unwrap()["saved"],
        saved["saved"]
    );
    drop(window);
    drop(owner);
    assert_eq!(a.request(json!({}))["ip"], direct);
    assert_eq!(
        ps("@(Get-NetAdapter | Where-Object {$_.Name -like 'CloakLink*'}).Count"),
        "0"
    );
    assert_eq!(ps(routes_script), before_routes);
    assert!(ps(&pids_script).is_empty());
    assert!(!fs::read_dir(directory.path()).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("session-")));
    for (path, bytes) in protected {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    println!("Reconnect replayed saved rules with new session; both legacy presets passed; Direct egress, exact routes, adapters, children, runtime cleanup and protected files verified");
}

// Explicit opt-in: exercises the real capture-free Proxy mode and reconnect supervisor.
// Uses a temporary directory with a copy of the saved profile; production settings/history are untouched.
#[test]
#[ignore = "Requires elevation, a saved matching profile, Internet and exclusive use of CloakLink adapters"]
fn proxy_mode_real_tun() {
    use std::time::{Duration, Instant};
    let ps = |script: &str| {
        String::from_utf8(
            profile::output(
                profile::command("powershell.exe").args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    script,
                ]),
                &[],
                30,
            )
            .unwrap(),
        )
        .unwrap()
        .trim()
        .to_owned()
    };
    let adapter_count =
        || ps("@(Get-NetAdapter | Where-Object {$_.Name -like 'CloakLink*'}).Count");
    let route_adapter_count =
        || ps("@(Get-NetAdapter | Where-Object {$_.Name -eq 'CloakLink Route'}).Count");
    let firewall_count = || {
        ps("@(Get-NetFirewallRule -Group 'CloakLink LAN proxies' -ErrorAction SilentlyContinue).Count")
    };
    let process_names = || {
        ps("@(Get-Process ck-client,openvpn,cloaklink-engine,sing-box -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName) -join ','")
    };
    assert_eq!(adapter_count(), "0");
    assert_eq!(process_names(), "");
    let real =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("local.cloaklink.desktop");
    let protected: Vec<_> = ["settings.dpapi", "profile.dpapi"]
        .into_iter()
        .map(|name| {
            let path = real.join(name);
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();
    let parent = tempfile::tempdir().unwrap();
    let directory = profile::secure_temp(parent.path()).unwrap();
    fs::copy(
        real.join("profile.dpapi"),
        directory.path().join("profile.dpapi"),
    )
    .unwrap();
    let mut settings = Settings::load(&real).unwrap();
    settings.proxy.enabled = false;
    settings.proxy.address.clear();
    let socks_listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let http_listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    drop((socks_listener, http_listener));
    assert_ne!(socks_port, http_port);
    settings.proxy.socks_port = socks_port;
    settings.proxy.http_port = http_port;
    settings.proxy.username = "lanuser".into();
    settings.proxy.password = "lantestpass123".into();
    settings.policy = None;
    settings.apps.clear();
    settings.save(directory.path()).unwrap();
    let (owner, window) = app(directory.path());
    let policy = json!({"default":"direct","rules":[
        {"id":"domain-vpn","route":"vpn","match":{"domain":"one.one.one.one"}},
        {"id":"ip-vpn","route":"vpn","match":{"ipCidr":"1.1.1.1/32"}}
    ]});
    let saved = invoke(
        &window,
        "save_policy",
        json!({"baseRevision":"0","policy":policy}),
    )
    .unwrap();
    assert_eq!(saved["saved"]["revision"], "1");
    let curl = |args: &[&str]| -> std::result::Result<String, String> {
        let mut command = profile::command("C:\\Windows\\System32\\curl.exe");
        command.args(args);
        let output = profile::output(&mut command, &[], 35).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&output);
        text.lines()
            .find_map(|line| line.strip_prefix("ip="))
            .map(|ip| ip.trim().to_string())
            .ok_or_else(|| format!("no ip= in curl output: {text}"))
    };
    let direct_ip = curl(&[
        "--noproxy",
        "*",
        "--silent",
        "--fail",
        "--max-time",
        "20",
        "https://1.1.1.1/cdn-cgi/trace",
    ])
    .unwrap();
    let connected = invoke(&window, "connect", json!({"mode":"proxy","apps":[]})).unwrap();
    assert_eq!(connected["phase"], "connected", "{connected}");
    assert_eq!(connected["mode"], "proxy");
    assert_eq!(connected["reconnect"]["unlimited"], true);
    let address = connected["proxy"]["address"].as_str().unwrap().to_string();
    let socks = connected["proxy"]["socksPort"].as_u64().unwrap();
    let http = connected["proxy"]["httpPort"].as_u64().unwrap();
    let user = settings.proxy.username.clone();
    let password = settings.proxy.password.clone();
    let session = connected["policy"]["session"].as_str().unwrap().to_string();
    assert_eq!(
        route_adapter_count(),
        "0",
        "Proxy mode must not create the capture adapter"
    );
    assert_eq!(
        adapter_count(),
        "1",
        "only the OpenVPN Wintun adapter may exist"
    );
    let names = process_names();
    assert!(
        !names.contains("sing-box"),
        "Proxy mode must use cloaklink-engine, not the separate proxy process: {names}"
    );
    assert_eq!(
        names.split(',').count(),
        3,
        "expected cloak, OpenVPN and engine children: {names}"
    );
    assert!(
        !Settings::load(directory.path()).unwrap().proxy.enabled,
        "Proxy mode must not flip the saved VPN-mode toggle"
    );
    // The PC itself must not be captured while Proxy mode is active.
    assert_eq!(
        curl(&[
            "--noproxy",
            "*",
            "--silent",
            "--fail",
            "--max-time",
            "20",
            "https://1.1.1.1/cdn-cgi/trace",
        ])
        .unwrap(),
        direct_ip
    );
    let socks_proxy = format!("socks5h://{user}:{password}@{address}:{socks}");
    let http_proxy = format!("http://{user}:{password}@{address}:{http}");
    let trace = |proxy: &str, url: &str| {
        curl(&[
            "--noproxy",
            "",
            "--silent",
            "--fail",
            "--max-time",
            "30",
            "--proxy",
            proxy,
            url,
        ])
    };
    // Authentication is required on both listeners.
    assert!(curl(&[
        "--silent",
        "--max-time",
        "10",
        "--proxy",
        &format!("http://{address}:{http}"),
        "https://1.1.1.1/cdn-cgi/trace",
    ])
    .is_err());
    assert!(curl(&[
        "--silent",
        "--max-time",
        "10",
        "--proxy",
        &format!("socks5h://{address}:{socks}"),
        "https://1.1.1.1/cdn-cgi/trace",
    ])
    .is_err());
    // Default Passthrough: both protocols exit through the physical IP, not the VPN.
    // 1.0.0.1 is deliberately unmatched by the saved 1.1.1.1/32 rule.
    assert_eq!(
        trace(&socks_proxy, "https://1.0.0.1/cdn-cgi/trace").unwrap(),
        direct_ip
    );
    assert_eq!(
        trace(&http_proxy, "https://1.0.0.1/cdn-cgi/trace").unwrap(),
        direct_ip
    );

    // Live default Routed sends new proxy connections through the VPN.
    let applied = invoke(
        &window,
        "apply_policy",
        json!({"session":session,"baseRevision":"1","policy":{"default":"vpn","rules":[]}}),
    )
    .unwrap();
    assert_eq!(applied["active"]["revision"], "2");
    let vpn_ip = trace(&socks_proxy, "https://1.1.1.1/cdn-cgi/trace").unwrap();
    assert_ne!(vpn_ip, direct_ip, "Routed proxy egress must use the VPN");
    assert_eq!(
        trace(&http_proxy, "https://1.1.1.1/cdn-cgi/trace").unwrap(),
        vpn_ip
    );
    assert_eq!(
        trace(&socks_proxy, "https://1.0.0.1/cdn-cgi/trace").unwrap(),
        vpn_ip
    );

    // Live domain/IP rules override the Direct default for new connections.
    let applied = invoke(
        &window,
        "apply_policy",
        json!({"session":session,"baseRevision":"2","policy":policy}),
    )
    .unwrap();
    assert_eq!(applied["active"]["revision"], "3");
    assert_eq!(
        trace(&socks_proxy, "https://one.one.one.one/cdn-cgi/trace").unwrap(),
        vpn_ip,
        "domain rule must route one.one.one.one through the VPN"
    );
    assert_eq!(
        trace(&socks_proxy, "https://1.1.1.1/cdn-cgi/trace").unwrap(),
        vpn_ip,
        "IP rule must route 1.1.1.1 through the VPN"
    );
    assert_eq!(
        trace(&http_proxy, "https://1.1.1.1/cdn-cgi/trace").unwrap(),
        vpn_ip
    );
    assert_eq!(
        trace(&socks_proxy, "https://1.0.0.1/cdn-cgi/trace").unwrap(),
        direct_ip,
        "unmatched proxy connections must use the physical network"
    );

    let kill_engine = || {
        ps("Get-Process cloaklink-engine -ErrorAction SilentlyContinue | Stop-Process -Force");
    };
    let wait_phase = |phase: &str, timeout: Duration| -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let status = invoke(&window, "status", json!({})).unwrap();
            if status["phase"] == phase {
                return status;
            }
            if Instant::now() >= deadline {
                panic!("timed out waiting for phase {phase}; last status: {status}");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    // Killing the tunnel component triggers reconnecting; the supervisor reconnects
    // with a new session and replays the saved rules.
    kill_engine();
    let reconnecting = wait_phase("reconnecting", Duration::from_secs(15));
    assert_eq!(reconnecting["mode"], "proxy");
    assert_eq!(reconnecting["reconnect"]["unlimited"], true);
    assert!(reconnecting["reconnect"]["attempt"].as_u64().unwrap() >= 1);
    let restored = wait_phase("connected", Duration::from_secs(90));
    assert_eq!(restored["mode"], "proxy");
    assert_ne!(restored["policy"]["session"], session);
    assert_eq!(route_adapter_count(), "0");
    assert_eq!(adapter_count(), "1");
    assert_eq!(
        trace(&socks_proxy, "https://1.1.1.1/cdn-cgi/trace").unwrap(),
        vpn_ip
    );
    assert_eq!(
        trace(&socks_proxy, "https://1.0.0.1/cdn-cgi/trace").unwrap(),
        direct_ip
    );

    // Stop during a reconnect attempt cancels it and cleans up completely.
    kill_engine();
    let reconnecting = wait_phase("reconnecting", Duration::from_secs(15));
    assert_eq!(reconnecting["phase"], "reconnecting");
    let stopped = invoke(&window, "disconnect", json!({})).unwrap();
    assert_eq!(stopped["phase"], "disconnected", "{stopped}");
    assert_eq!(process_names(), "");
    assert_eq!(adapter_count(), "0");
    assert_eq!(firewall_count(), "0");
    assert!(!fs::read_dir(directory.path()).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("session-")));
    assert!(!Settings::load(directory.path()).unwrap().proxy.enabled);
    drop(window);
    drop(owner);
    for (path, bytes) in protected {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    println!("PASS: Proxy mode real listeners, no capture adapter, PC stays direct, auth, Passthrough/Routed/domain/IP live rules, saved-policy reconnect replay, Stop during retry, complete cleanup");
}
