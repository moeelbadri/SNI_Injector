use crate::{Result, Settings};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};

pub fn command(path: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(path);
    cmd.creation_flags(0x08000000);
    cmd
}

pub const CANCELLED: &str = "CloakLink operation cancelled.";

fn run_output(
    cmd: &mut Command,
    input: &[u8],
    timeout: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(error) = stdin.write_all(input) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.to_string());
        }
    }
    // Drain both pipes concurrently: certificate output and SSH diagnostics can exceed a Windows pipe buffer.
    let stdout = child.stdout.take().ok_or("Missing process output")?;
    let stderr = child.stderr.take().ok_or("Missing process diagnostics")?;
    let read = |mut pipe: Box<dyn Read + Send>| {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).map(|_| bytes)
    };
    let out = std::thread::spawn(move || read(Box::new(stdout)));
    let err = std::thread::spawn(move || read(Box::new(stderr)));
    let start = Instant::now();
    let exit = loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CANCELLED.into());
        }
        if let Some(exit) = child.try_wait().map_err(|e| e.to_string())? {
            break exit;
        }
        if start.elapsed() > Duration::from_secs(timeout) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Operation timed out. Check SSH access and server connectivity.".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let bytes = out
        .join()
        .map_err(|_| "Output reader failed")?
        .map_err(|e| e.to_string())?;
    let diagnostics = err
        .join()
        .map_err(|_| "Diagnostic reader failed")?
        .map_err(|e| e.to_string())?;
    if !exit.success() {
        return Err(String::from_utf8_lossy(&diagnostics)
            .chars()
            .take(1800)
            .collect());
    }
    Ok(bytes)
}

pub fn output(cmd: &mut Command, input: &[u8], timeout: u64) -> Result<Vec<u8>> {
    run_output(cmd, input, timeout, None)
}

pub fn output_cancel(
    cmd: &mut Command,
    input: &[u8],
    timeout: u64,
    cancel: &AtomicBool,
) -> Result<Vec<u8>> {
    run_output(cmd, input, timeout, Some(cancel))
}

pub fn validate(settings: &Settings) -> Result<()> {
    fn atom(s: &str) -> bool {
        !s.is_empty()
            && s.len() < 256
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c))
    }
    if !atom(&settings.host)
        || !atom(&settings.user)
        || !atom(&settings.container)
        || settings.port == 0
    {
        return Err(
            "Use a valid SSH hostname/alias, user, port, and Docker container name.".into(),
        );
    }
    if !matches!(settings.auth.as_str(), "key" | "password" | "private_key") {
        return Err("Unknown SSH authentication method.".into());
    }
    if settings.sni.len() > 253
        || !settings.sni.contains('.')
        || settings.sni.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return Err("Enter a valid TLS SNI hostname, without https:// or a path.".into());
    }
    Ok(())
}

fn ssh_config(settings: &Settings) -> Result<Vec<(String, String)>> {
    validate(settings)?;
    let bytes = output(
        command("ssh.exe").args([
            "-G",
            "-p",
            &settings.port.to_string(),
            "-l",
            &settings.user,
            "--",
            &settings.host,
        ]),
        &[],
        10,
    )?;
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        })
        .collect())
}

fn config_value<'a>(config: &'a [(String, String)], name: &str) -> Option<&'a str> {
    config
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn endpoint(settings: &Settings) -> Result<String> {
    let config = ssh_config(settings)?;
    let host = config_value(&config, "hostname").ok_or("SSH did not resolve the hostname")?;
    (host, settings.port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .find(|a| a.is_ipv4())
        .map(|a| a.ip().to_string())
        .ok_or_else(|| "An IPv4 server endpoint is required.".into())
}

fn remote(settings: &Settings, request: Value) -> Result<Value> {
    validate(settings)?;
    let script = include_str!("server.py");
    let remote_command = format!("python3 -c '{}'", script.replace('\'', "'\\''"));
    let input = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let bytes = if settings.auth == "key" {
        output(
            command("ssh.exe").args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ConnectTimeout=10",
                "-p",
                &settings.port.to_string(),
                "-l",
                &settings.user,
                "--",
                &settings.host,
                &remote_command,
            ]),
            &input,
            90,
        )?
    } else {
        let config = ssh_config(settings)?;
        if config_value(&config, "proxyjump").is_some_and(|s| s != "none")
            || config_value(&config, "proxycommand").is_some_and(|s| s != "none")
        {
            return Err("Password or pasted-key authentication with SSH jump hosts is not supported; use SSH config/key mode.".into());
        }
        let host = config_value(&config, "hostname").ok_or("Missing SSH hostname")?;
        let address = (host, settings.port)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .next()
            .ok_or("Cannot resolve SSH host")?;
        let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(10))
            .map_err(|e| e.to_string())?;
        let mut session = ssh2::Session::new().map_err(|e| e.to_string())?;
        session.set_timeout(90000);
        session.set_tcp_stream(tcp);
        session.handshake().map_err(|e| e.to_string())?;
        let (key, _) = session
            .host_key()
            .ok_or("SSH server supplied no host key")?;
        let mut known = session.known_hosts().map_err(|e| e.to_string())?;
        let home = std::env::var_os("USERPROFILE").ok_or("USERPROFILE is unavailable")?;
        known
            .read_file(
                &PathBuf::from(home).join(".ssh/known_hosts"),
                ssh2::KnownHostFileKind::OpenSSH,
            )
            .map_err(|e| {
                format!("Cannot read known_hosts: {e}. Connect once using Windows ssh first.")
            })?;
        if !matches!(
            known.check_port(host, settings.port, key),
            ssh2::CheckResult::Match
        ) {
            return Err("SSH host key is unknown or changed. Verify it with Windows ssh before continuing; verification is never bypassed.".into());
        }
        if settings.auth == "private_key" {
            if settings.private_key.trim().is_empty() {
                return Err("Paste your SSH private key first.".into());
            }
            // This Windows SSH backend authenticates from a file; restrict access before writing it.
            let directory = secure_temp(&std::env::temp_dir())?;
            let key_path = directory.path().join("ssh.key");
            fs::write(&key_path, settings.private_key.replace("\r\n", "\n"))
                .map_err(|e| e.to_string())?;
            session
                .userauth_pubkey_file(
                    &settings.user,
                    None,
                    &key_path,
                    if settings.key_passphrase.is_empty() {
                        None
                    } else {
                        Some(&settings.key_passphrase)
                    },
                )
                .map_err(|_| {
                    "SSH private-key authentication failed. Check the key format and passphrase; use SSH config/key mode for keys unsupported by the Windows SSH backend."
                })?;
        } else {
            session
                .userauth_password(&settings.user, &settings.password)
                .map_err(|_| "SSH password authentication failed")?;
        }
        let mut channel = session.channel_session().map_err(|e| e.to_string())?;
        channel.exec(&remote_command).map_err(|e| e.to_string())?;
        channel.write_all(&input).map_err(|e| e.to_string())?;
        channel.send_eof().map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        channel.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        let mut errors = String::new();
        channel
            .stderr()
            .read_to_string(&mut errors)
            .map_err(|e| e.to_string())?;
        channel.wait_close().map_err(|e| e.to_string())?;
        if channel.exit_status().map_err(|e| e.to_string())? != 0 {
            return Err(errors.chars().take(1800).collect());
        }
        bytes
    };
    serde_json::from_slice(&bytes).map_err(|_| {
        "Server returned an invalid profile response. Requires Python 3 on the SSH host.".into()
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    pub server_ip: String,
    pub cloak_port: u16,
    pub sni: String,
    pub container: String,
}

fn metadata(settings: &Settings, value: &Value) -> Result<Metadata> {
    let mut v = value.clone();
    v["serverIp"] = json!(endpoint(settings)?);
    // Cloak's authenticated ClientHello SNI is independent of the server's fallback RedirAddr.
    v["sni"] = json!(settings.sni);
    serde_json::from_value(v).map_err(|e| e.to_string())
}

pub fn inspect(settings: &Settings) -> Result<Metadata> {
    metadata(
        settings,
        &remote(
            settings,
            json!({"action":"inspect", "container":settings.container}),
        )?,
    )
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub metadata: Metadata,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub client_id: String,
    pub private_key: String,
    pub ca: String,
    pub cert: String,
    pub tls_auth: String,
    pub uid: String,
    pub public_key: String,
    pub cipher: String,
    pub data_ciphers: String,
    pub auth: String,
}

pub(crate) fn dpapi(data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into().map_err(|_| "Profile too large")?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: Windows reads input only during the call and allocates output with LocalAlloc.
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(format!(
            "Windows profile encryption failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: Successful DPAPI call returns cbData valid bytes. Release its allocation after copying.
    let bytes = unsafe {
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        bytes
    };
    Ok(bytes)
}

pub fn load(directory: &Path) -> Result<Profile> {
    let encrypted = fs::read(directory.join("profile.dpapi"))
        .map_err(|_| "Fetch a device profile before connecting.")?;
    serde_json::from_slice(&dpapi(&encrypted, false)?).map_err(|e| e.to_string())
}

pub fn secure_temp(directory: &Path) -> Result<tempfile::TempDir> {
    let dir = tempfile::Builder::new()
        .prefix("session-")
        .tempdir_in(directory)
        .map_err(|e| e.to_string())?;
    let sid = output(
        command("powershell.exe").args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
        ]),
        &[],
        10,
    )?;
    let grant = format!("*{}:(OI)(CI)F", String::from_utf8_lossy(&sid).trim());
    output(
        command("icacls.exe")
            .arg(dir.path())
            .args(["/inheritance:r", "/grant:r", &grant]),
        &[],
        10,
    )?;
    Ok(dir)
}

pub fn tool(name: &str) -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("Missing project root")?;
    let program = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Program Files"));
    let mut candidates = vec![
        exe.parent()
            .ok_or("Missing executable directory")?
            .join("tools")
            .join(name),
        root.join("tools").join(name),
    ];
    match name {
        "cloaklink-engine.exe" => candidates.push(
            root.join("tools")
                .join("cloaklink-engine-spike")
                .join("cloaklink-engine.exe"),
        ),
        "openvpn.exe" => candidates.push(program.join("OpenVPN/bin/openvpn.exe")),
        "openssl.exe" => candidates.push(program.join("Git/usr/bin/openssl.exe")),
        "ck-client.exe" => candidates.push(root.join("ck-client-windows-amd64-v2.12.0.exe")),
        "wintun.dll" => candidates.push(program.join("AmneziaVPN/wintun.dll")),
        _ => (),
    }
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("Missing {name}. See CLOAKLINK.md for local dependencies."))
}

pub fn provision(settings: &Settings, directory: &Path) -> Result<Metadata> {
    validate(settings)?;
    let dir = secure_temp(directory)?;
    let openssl = tool("openssl.exe")?;
    let existing = load(directory).ok().filter(|p| {
        p.host == settings.host
            && p.user == settings.user
            && p.port == settings.port
            && p.metadata.container == settings.container
    });
    let client_id = existing
        .as_ref()
        .map(|p| p.client_id.clone())
        .unwrap_or_else(|| format!("cloaklink-{}", uuid::Uuid::new_v4().simple()));
    let key_path = dir.path().join("device.key");
    if let Some(profile) = &existing {
        fs::write(&key_path, &profile.private_key).map_err(|e| e.to_string())?;
    } else {
        output(
            command(&openssl)
                .args([
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                    "-out",
                ])
                .arg(&key_path),
            &[],
            30,
        )?;
    }
    let csr = output(
        command(&openssl)
            .args(["req", "-config", "-", "-new", "-sha256", "-key"])
            .arg(&key_path)
            .args(["-subj", &format!("/CN={client_id}")]),
        &[],
        30,
    )?;
    let result = remote(
        settings,
        json!({"action":"provision", "container":settings.container, "clientId":client_id, "csr":String::from_utf8_lossy(&csr)}),
    )?;
    let field = |key: &str| {
        result[key]
            .as_str()
            .map(String::from)
            .ok_or_else(|| format!("Missing profile field {key}"))
    };
    let metadata = metadata(settings, &result)?;
    let profile = Profile {
        metadata: metadata.clone(),
        host: settings.host.clone(),
        user: settings.user.clone(),
        port: settings.port,
        client_id,
        private_key: fs::read_to_string(key_path).map_err(|e| e.to_string())?,
        ca: field("ca")?,
        cert: field("cert")?,
        tls_auth: field("tlsAuth")?,
        uid: field("uid")?,
        public_key: field("publicKey")?,
        cipher: field("cipher")?,
        data_ciphers: field("dataCiphers")?,
        auth: field("auth")?,
    };
    let ca = dir.path().join("ca.crt");
    let cert = dir.path().join("client.crt");
    fs::write(&ca, &profile.ca).map_err(|e| e.to_string())?;
    fs::write(&cert, &profile.cert).map_err(|e| e.to_string())?;
    output(
        command(&openssl)
            .args(["verify", "-purpose", "sslclient", "-CAfile"])
            .arg(&ca)
            .arg(&cert),
        &[],
        10,
    )?;
    let encrypted = dpapi(
        &serde_json::to_vec(&profile).map_err(|e| e.to_string())?,
        true,
    )?;
    let pending = directory.join("profile.pending");
    fs::write(&pending, encrypted).map_err(|e| e.to_string())?;
    fs::rename(pending, directory.join("profile.dpapi")).map_err(|e| e.to_string())?;
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_profiles_round_trip_and_do_not_contain_plaintext() {
        let secret = b"private test material, not a live credential";
        let encrypted = dpapi(secret, true).unwrap();
        assert!(!encrypted
            .windows(secret.len())
            .any(|window| window == secret));
        assert_eq!(dpapi(&encrypted, false).unwrap(), secret);
    }
    #[test]
    fn ssh_settings_reject_option_and_shell_injection() {
        for host in ["-oProxyCommand=evil", "good;evil", "good\nroot", "a b"] {
            assert!(validate(&Settings {
                host: host.into(),
                ..Settings::default()
            })
            .is_err());
        }
        for sni in [
            "https://www.instagram.com",
            "bad/name.com",
            "a..com",
            "-bad.com",
        ] {
            assert!(validate(&Settings {
                sni: sni.into(),
                ..Settings::default()
            })
            .is_err());
        }
        assert!(validate(&Settings::default()).is_ok());
    }
}
