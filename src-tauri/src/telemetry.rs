use crate::{profile, tunnel::TrafficStats, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_SESSIONS: usize = 100;
const MAX_DOMAINS: usize = 1000;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainUsage {
    pub destination: String,
    pub download: u64,
    pub upload: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    id: String,
    started_at: u64,
    updated_at: u64,
    pub outcome: String,
    mode: String,
    uptime_seconds: u64,
    download: u64,
    upload: u64,
    domains: Vec<DomainUsage>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Metadata {
    host: String,
    #[serde(rename = "destinationIP")]
    destination_ip: String,
    destination_port: String,
    process_path: String,
    #[serde(rename = "processID")]
    process_id: u32,
    process_birth: String,
    cloaklink: Option<Decision>,
    network: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    revision: String,
    rule_id: String,
    route: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    id: String,
    metadata: Metadata,
    download: u64,
    upload: u64,
    chains: Vec<String>,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    download_rate: f64,
    #[serde(default)]
    upload_rate: f64,
}

#[derive(Deserialize)]
struct Snapshot {
    connections: Option<Vec<Connection>>,
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub connections: Vec<Connection>,
    pub sessions: Vec<Session>,
    pub error: Option<String>,
}

pub fn load(directory: &Path) -> Result<View> {
    let path = directory.join("traffic-history.dpapi");
    let mut sessions: Vec<Session> = if path.exists() {
        let encrypted = fs::read(path).map_err(|e| e.to_string())?;
        serde_json::from_slice(&profile::dpapi(&encrypted, false)?).map_err(|e| e.to_string())?
    } else {
        vec![]
    };
    // A running record on disk is a checkpoint, not evidence the tunnel survived app exit.
    for session in &mut sessions {
        if session.outcome == "active" {
            session.outcome = "interrupted".into();
        }
    }
    Ok(View {
        sessions,
        ..View::default()
    })
}

pub struct Monitor {
    directory: PathBuf,
    port: u16,
    secret: String,
    primary_origin: String,
    pub proxy_api: Option<(u16, String)>,
    client: reqwest::blocking::Client,
    pub view: View,
    previous: HashMap<String, (u64, u64)>,
    sampled_at: Option<Instant>,
    saved_at: Instant,
}

impl Monitor {
    pub fn start(
        directory: &Path,
        mode: &str,
        port: u16,
        secret: String,
        primary_origin: &str,
    ) -> Result<Self> {
        let mut view = load(directory)?;
        view.sessions.insert(
            0,
            Session {
                id: uuid::Uuid::new_v4().to_string(),
                started_at: now(),
                updated_at: now(),
                outcome: "active".into(),
                mode: mode.into(),
                uptime_seconds: 0,
                download: 0,
                upload: 0,
                domains: vec![],
            },
        );
        view.sessions.truncate(MAX_SESSIONS);
        let monitor = Self {
            directory: directory.to_owned(),
            port,
            secret,
            primary_origin: primary_origin.into(),
            proxy_api: None,
            client: reqwest::blocking::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(1))
                .build()
                .map_err(|e| e.to_string())?,
            view,
            previous: HashMap::new(),
            sampled_at: None,
            saved_at: Instant::now(),
        };
        monitor.save()?;
        Ok(monitor)
    }

    fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.view.sessions).map_err(|e| e.to_string())?;
        let encrypted = profile::dpapi(&bytes, true)?;
        // Replace atomically so a crash cannot destroy the previous encrypted checkpoint.
        let mut temporary =
            tempfile::NamedTempFile::new_in(&self.directory).map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut temporary, &encrypted).map_err(|e| e.to_string())?;
        temporary.as_file().sync_all().map_err(|e| e.to_string())?;
        temporary
            .persist(self.directory.join("traffic-history.dpapi"))
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn snapshot(&self, port: u16, secret: &str) -> Result<Snapshot> {
        let response = self
            .client
            .get(format!("http://127.0.0.1:{port}/connections"))
            .bearer_auth(secret)
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(|e| e.to_string())?;
        let mut bytes = vec![];
        response
            .take(8 * 1024 * 1024)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    }

    pub fn sample(&mut self, traffic: TrafficStats) {
        let at = Instant::now();
        let session = &mut self.view.sessions[0];
        session.updated_at = now();
        session.uptime_seconds = traffic.uptime_seconds;
        session.download = traffic.download_bytes;
        session.upload = traffic.upload_bytes;
        // The watchdog and UI both read status; collect only once per second.
        if self
            .sampled_at
            .is_some_and(|previous| at.duration_since(previous).as_secs_f64() < 1.0)
        {
            return;
        }
        let snapshot = (|| -> Result<Vec<Connection>> {
            let mut connections = self
                .snapshot(self.port, &self.secret)?
                .connections
                .unwrap_or_default();
            let primary_prefix = if self.primary_origin == "lanProxy" {
                "proxy"
            } else {
                "pc"
            };
            for connection in &mut connections {
                connection.origin = self.primary_origin.clone();
                connection.id = format!("{primary_prefix}:{}", connection.id);
            }
            if let Some((port, secret)) = &self.proxy_api {
                let mut proxy = self
                    .snapshot(*port, secret)?
                    .connections
                    .unwrap_or_default();
                for connection in &mut proxy {
                    connection.origin = "lanProxy".into();
                    connection.id = format!("proxy:{}", connection.id);
                }
                connections.extend(proxy);
            }
            Ok(connections)
        })();
        match snapshot {
            Ok(connections) => {
                self.observe(connections, at);
                self.view.error = None;
            }
            Err(error) => {
                self.view.connections.clear();
                self.view.error = Some(format!("Connection sampling unavailable: {error}"));
            }
        }
        if self.saved_at.elapsed() >= Duration::from_secs(15) {
            match self.save() {
                Ok(()) => self.saved_at = Instant::now(),
                Err(error) => {
                    self.view.error = Some(format!("History could not be saved: {error}"))
                }
            }
        }
    }

    fn observe(&mut self, connections: Vec<Connection>, at: Instant) {
        let elapsed = self
            .sampled_at
            .map(|previous| at.duration_since(previous).as_secs_f64());
        let mut previous = HashMap::new();
        let mut visible = vec![];
        for mut connection in connections {
            let old = self.previous.get(&connection.id);
            let (download, upload) = old.copied().unwrap_or_default();
            let received = connection.download.saturating_sub(download);
            let sent = connection.upload.saturating_sub(upload);
            // A new connection has no observation interval: don't invent an initial speed.
            if let (Some(_), Some(seconds)) = (old, elapsed) {
                connection.download_rate = received as f64 / seconds;
                connection.upload_rate = sent as f64 / seconds;
            }
            previous.insert(
                connection.id.clone(),
                (connection.download, connection.upload),
            );
            // Live visibility includes Direct, but saved usage remains VPN-only.
            if !connection.chains.iter().any(|tag| tag == "vpn") {
                visible.push(connection);
                continue;
            }
            let destination = if connection.metadata.host.is_empty() {
                format!("{} (domain unknown)", connection.metadata.destination_ip)
            } else {
                connection
                    .metadata
                    .host
                    .trim_end_matches('.')
                    .to_lowercase()
            };
            let domains = &mut self.view.sessions[0].domains;
            let destination = if domains.len() >= MAX_DOMAINS
                && !domains.iter().any(|d| d.destination == destination)
            {
                "Other destinations (history limit)".into()
            } else {
                destination
            };
            if let Some(usage) = domains.iter_mut().find(|d| d.destination == destination) {
                usage.download += received;
                usage.upload += sent;
            } else {
                domains.push(DomainUsage {
                    destination,
                    download: received,
                    upload: sent,
                });
            }
            visible.push(connection);
        }
        self.previous = previous;
        self.view.connections = visible;
        self.sampled_at = Some(at);
    }

    pub fn finish(&mut self, outcome: &str) -> Result<()> {
        // Error cleanup can be reached by both the heartbeat and reconnect supervisor.
        // Once a session leaves "active", finishing again is a no-op.
        if self.view.sessions[0].outcome != "active" {
            return Ok(());
        }
        self.view.sessions[0].outcome = outcome.into();
        self.view.sessions[0].updated_at = now();
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sampled_history_counts_deltas_once_separates_unknown_ips_and_survives_restart() {
        let directory = tempfile::tempdir().unwrap();
        let connection = |id: &str, host: &str, ip: &str, download, upload, outbound| {
            json!({"id":id,"metadata":{"host":host,"destinationIP":ip,
                "destinationPort":"443","network":"tcp","processPath":"C:\\app.exe"},
                "download":download,"upload":upload,"chains":[outbound]})
        };
        let snapshots = [
            json!({"connections":[connection("a", "EXAMPLE.com.", "1.2.3.4", 100, 9, "vpn")]}),
            json!({"connections":[connection("proxy", "proxy.example.com", "5.6.7.8", 15, 3, "vpn")]}),
            json!({"connections":[
                connection("a", "example.com", "1.2.3.4", 350, 19, "vpn"),
                connection("b", "example.com", "1.2.3.5", 70, 4, "vpn"),
                connection("c", "", "2.3.4.5", 13, 2, "vpn"),
                connection("d", "", "3.4.5.6", 27, 6, "vpn"),
                connection("e", "direct.example", "4.5.6.7", 9999, 8888, "direct"),
            ]}),
            json!({"connections":[connection("proxy", "proxy.example.com", "5.6.7.8", 90, 8, "vpn")]}),
            json!({"connections":null}),
            json!({"connections":null}),
        ];
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            for snapshot in snapshots {
                let (mut socket, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(socket.try_clone().unwrap());
                let mut line = String::new();
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let body = snapshot.to_string();
                write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            }
        });
        let mut monitor =
            Monitor::start(directory.path(), "apps", port, "secret".into(), "pc").unwrap();
        // Both controllers contribute to one VPN session, including cumulative proxy deltas.
        monitor.proxy_api = Some((port, "proxy-secret".into()));
        let mut traffic = TrafficStats::default();
        monitor.sample(traffic);
        std::thread::sleep(Duration::from_millis(1050));
        traffic.download_bytes = 900;
        traffic.upload_bytes = 75;
        traffic.uptime_seconds = 3;
        monitor.sample(traffic);
        assert_eq!(monitor.view.connections.len(), 6);
        assert_eq!(
            monitor
                .view
                .connections
                .iter()
                .filter(|c| c.origin == "lanProxy")
                .count(),
            1
        );
        assert!(monitor
            .view
            .connections
            .iter()
            .any(|c| c.origin == "pc" && c.chains.iter().any(|tag| tag == "direct")));
        assert!(
            monitor.view.connections[0].download_rate
                > monitor.view.connections[0].upload_rate * 10.0
        );
        assert_eq!(monitor.view.connections[1].download_rate, 0.0);
        let domains = &monitor.view.sessions[0].domains;
        assert!(!domains.iter().any(|d| d.destination == "direct.example"));
        assert_eq!(
            (
                domains[0].destination.as_str(),
                domains[0].download,
                domains[0].upload
            ),
            ("example.com", 420, 23)
        );
        assert_eq!(domains.len(), 4);
        let proxy_usage = domains
            .iter()
            .find(|d| d.destination == "proxy.example.com")
            .unwrap();
        assert_eq!((proxy_usage.download, proxy_usage.upload), (90, 8));
        std::thread::sleep(Duration::from_millis(1050));
        traffic.download_bytes = 1000;
        traffic.upload_bytes = 90;
        traffic.uptime_seconds = 4;
        monitor.sample(traffic);
        assert!(monitor.view.connections.is_empty());
        server.join().unwrap();
        monitor.finish("completed").unwrap();
        monitor.finish("error").unwrap();
        let loaded = load(directory.path()).unwrap();
        assert_eq!(
            (loaded.sessions[0].download, loaded.sessions[0].upload),
            (1000, 90)
        );
        assert_eq!(loaded.sessions[0].domains[0].download, 420);
        assert_eq!(loaded.sessions[0].outcome, "completed");
        let encrypted = fs::read(directory.path().join("traffic-history.dpapi")).unwrap();
        assert!(!String::from_utf8_lossy(&encrypted).contains("example.com"));
        let restarted =
            Monitor::start(directory.path(), "system", 1, "new-secret".into(), "pc").unwrap();
        assert_eq!(restarted.view.sessions.len(), 2);
        assert_eq!(
            load(directory.path()).unwrap().sessions[0].outcome,
            "interrupted"
        );
        assert_eq!(restarted.view.sessions[1].domains[0].upload, 23);
    }

    #[test]
    fn proxy_mode_primary_connections_use_lan_proxy_origin() {
        let directory = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(socket.try_clone().unwrap());
            let mut line = String::new();
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let body = json!({"connections":[{
                "id":"flow",
                "metadata":{"host":"example.com","destinationIP":"1.2.3.4",
                    "destinationPort":"443","network":"tcp","processPath":""},
                "download":10,"upload":5,"chains":["vpn"]
            }]})
            .to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        });
        let mut monitor =
            Monitor::start(directory.path(), "proxy", port, "secret".into(), "lanProxy").unwrap();
        monitor.sample(TrafficStats::default());
        assert_eq!(monitor.view.connections.len(), 1);
        assert_eq!(monitor.view.connections[0].origin, "lanProxy");
        assert_eq!(monitor.view.connections[0].id, "proxy:flow");
        server.join().unwrap();
    }
}
