import { invoke } from "@tauri-apps/api/core";
import { LivePick, type Flow } from "./live-pick";

type Mode = "apps" | "system" | "proxy";
type AppMode = "vpn" | "proxy";
type ProxySettings = {
  enabled: boolean;
  address: string;
  socksPort: number;
  httpPort: number;
  username: string;
  password: string;
};
type LanInterface = { name: string; address: string; subnet: string; isDefault: boolean };
type Settings = {
  host: string;
  user: string;
  port: number;
  container: string;
  sni: string;
  auth: "key" | "password" | "private_key";
  password: string;
  private_key: string;
  key_passphrase: string;
  proxy: ProxySettings;
  apps: string[];
};
type Metadata = {
  serverIp: string;
  cloakPort: number;
  sni: string;
  container: string;
};
type Usage = { download: number; upload: number };
type DomainUsage = Usage & { destination: string };
type Session = Usage & {
  id: string;
  startedAt: number;
  updatedAt: number;
  outcome: string;
  mode: string;
  uptimeSeconds: number;
  domains: DomainUsage[];
};
type Connection = Usage & Flow & {
  id: string;
  metadata: {
    host: string;
    destinationIP: string;
    destinationPort: string;
    processPath: string;
    network: string;
  };
  downloadRate: number;
  uploadRate: number;
};
type TrafficHistory = {
  connections: Connection[];
  sessions: Session[];
  error: string | null;
};
type Status = {
  phase: "disconnected" | "connecting" | "connected" | "reconnecting" | "error";
  message: string;
  profileReady: boolean;
  mode: string;
  apps: string[];
  proxy: { address: string; socksPort: number; httpPort: number } | null;
  policy: { confirmed: boolean } | null;
  reconnect: { attempt: number; unlimited: boolean } | null;
  traffic: {
    uptimeSeconds: number;
    downloadBytes: number;
    uploadBytes: number;
    downloadBytesPerSecond: number;
    uploadBytesPerSecond: number;
  } | null;
};

function element<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Missing interface element: ${id}`);
  return found as T;
}
const themeToggle = element<HTMLButtonElement>("theme-toggle");
const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
let theme: "light" | "dark" | null = null;
try {
  const saved = localStorage.getItem("cloaklink-theme");
  if (saved === "light" || saved === "dark") theme = saved;
} catch {
  // Theme switching still works if WebView storage is unavailable.
}
function renderTheme(): void {
  const dark = theme === "dark" || (theme === null && systemTheme.matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  themeToggle.setAttribute("aria-pressed", String(dark));
}
themeToggle.addEventListener("click", () => {
  theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  renderTheme();
  try {
    localStorage.setItem("cloaklink-theme", theme);
  } catch {
    // Keep the selected theme for this window even when it cannot be saved.
  }
});
systemTheme.addEventListener("change", renderTheme);
renderTheme();

const host = element<HTMLInputElement>("host");
const user = element<HTMLInputElement>("user");
const port = element<HTMLInputElement>("port");
const container = element<HTMLInputElement>("container");
const sni = element<HTMLInputElement>("sni");
const auth = element<HTMLSelectElement>("auth");
const password = element<HTMLInputElement>("password");
const privateKey = element<HTMLTextAreaElement>("private-key");
const keyPassphrase = element<HTMLInputElement>("key-passphrase");
const consent = element<HTMLInputElement>("consent");
const form = element<HTMLFormElement>("server-form");
const proxyForm = element<HTMLFormElement>("proxy-form");
const proxyToggle = element<HTMLElement>("proxy-toggle");
const proxyEnabled = element<HTMLInputElement>("proxy-enabled");
const proxyOptions = element<HTMLFieldSetElement>("proxy-options");
const proxyAddress = element<HTMLSelectElement>("proxy-address");
const proxySocksPort = element<HTMLInputElement>("proxy-socks-port");
const proxyHttpPort = element<HTMLInputElement>("proxy-http-port");
const proxyUser = element<HTMLInputElement>("proxy-user");
const proxyPassword = element<HTMLInputElement>("proxy-password");
const proxyAdapterHint = element<HTMLElement>("proxy-adapter-hint");
const refreshAdapters = element<HTMLButtonElement>("refresh-adapters");
const applyProxyAdapter = element<HTMLButtonElement>("apply-proxy-adapter");
const provision = element<HTMLButtonElement>("provision");
const connect = element<HTMLButtonElement>("connect");
const modes = [
  ...document.querySelectorAll<HTMLInputElement>('input[name="mode"]'),
];
const modeButtons = [
  ...document.querySelectorAll<HTMLButtonElement>("[data-app-mode]"),
];
const modeDescription = element<HTMLParagraphElement>("mode-description");
const vpnModePanel = element<HTMLDivElement>("vpn-mode-panel");
const proxyModePanel = element<HTMLElement>("proxy-mode-panel");
const livePickPanel = element<HTMLElement>("live-pick");
const serverDetails = element<HTMLDetailsElement>("server-details");
serverDetails.addEventListener("toggle", () => {
  serverPanelTouched = true;
});
const desktop = "__TAURI_INTERNALS__" in window;
let state: Status = {
  phase: "disconnected",
  message: "Prepare a device profile, then choose your route.",
  profileReady: false,
  mode: "apps",
  apps: [],
  traffic: null,
  proxy: null,
  policy: null,
  reconnect: null,
};
let appMode: AppMode = "vpn";
let vpnScope: "apps" | "system" = "system";
try {
  if (localStorage.getItem("cloaklink-app-mode") === "proxy")
    appMode = "proxy";
  if (localStorage.getItem("cloaklink-vpn-scope") === "apps")
    vpnScope = "apps";
} catch {
  // Mode selection still works for this window if storage is unavailable.
}
function persistMode(): void {
  try {
    localStorage.setItem("cloaklink-app-mode", appMode);
    localStorage.setItem("cloaklink-vpn-scope", vpnScope);
  } catch {
    // Keep the selected mode for this window even when it cannot be saved.
  }
}
let apps: string[] = [];
let busy = false;
let polling = false;
let initialized = false;
let statusKnown = false;
let serverPanelTouched = false;
let settingsVersion = 0;
let saveTimer: ReturnType<typeof setTimeout> | undefined;
let saveQueue: Promise<void> = Promise.resolve();
let lanInterfaces: LanInterface[] = [];
let history: TrafficHistory = { connections: [], sessions: [], error: null };
let trafficTab: "connections" | "sessions" | "domains" = "connections";
const trafficSort = element<HTMLSelectElement>("traffic-sort");
const trafficSearch = element<HTMLInputElement>("traffic-search");
const historySession = element<HTMLSelectElement>("history-session");
const livePick = new LivePick(command, action);

function sessionLabel(session: Session): string {
  const route =
    session.mode === "proxy" || session.mode === "policy"
      ? "Proxy mode"
      : session.mode === "system"
        ? "VPN mode"
        : "VPN mode · Selected apps";
  return `${new Date(session.startedAt * 1000).toLocaleString()} · ${route} · ${session.outcome}`;
}
function renderTraffic(): void {
  element<HTMLButtonElement>("clear-history").disabled =
    busy ||
    locked() ||
    !desktop ||
    !statusKnown ||
    (history.sessions.length === 0 && !history.error);
  for (const tab of document.querySelectorAll<HTMLButtonElement>(
    "[data-traffic-tab]",
  ))
    tab.setAttribute(
      "aria-pressed",
      String(tab.dataset.trafficTab === trafficTab),
    );
  element("history-session-field").hidden = trafficTab !== "domains";
  const selected = historySession.value;
  // Preserve the selector's focus and open menu during live polling.
  const options = [
    new Option("All retained sessions", "all"),
    ...history.sessions.map((s) => new Option(sessionLabel(s), s.id)),
  ];
  if (
    options.length !== historySession.options.length ||
    options.some(
      (o, i) =>
        o.value !== historySession.options[i]?.value ||
        o.text !== historySession.options[i]?.text,
    )
  ) {
    historySession.replaceChildren(...options);
    historySession.value = options.some((o) => o.value === selected)
      ? selected
      : "all";
  }
  element("traffic-error").hidden = !history.error;
  element("traffic-error").textContent = history.error || "";
  const head = element("traffic-head");
  const body = element("traffic-body");
  head.replaceChildren();
  body.replaceChildren();
  const query = trafficSearch.value.trim().toLowerCase();
  const total = (usage: Usage) => usage.download + usage.upload;
  const score = (usage: Usage) =>
    trafficSort.value === "download"
      ? usage.download
      : trafficSort.value === "upload"
        ? usage.upload
        : total(usage);
  const header = document.createElement("tr");
  const columns =
    trafficTab === "connections"
      ? [
          "Destination / application",
          "↓ Speed",
          "↑ Speed",
          "↓ Downloaded",
          "↑ Uploaded",
          "Total",
        ]
      : trafficTab === "sessions"
        ? [
            "Session started / route",
            "Duration",
            "↓ Downloaded",
            "↑ Uploaded",
            "Total",
            "Domains",
          ]
        : ["Domain / destination", "↓ Downloaded", "↑ Uploaded", "Total"];
  for (const title of columns) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = title;
    header.append(th);
  }
  head.append(header);
  const row = (values: string[], detail?: string): HTMLTableRowElement => {
    const tr = document.createElement("tr");
    for (const value of values) {
      const td = document.createElement("td");
      td.textContent = value;
      tr.append(td);
    }
    if (detail) {
      const small = document.createElement("small");
      small.textContent = detail;
      small.title = detail;
      tr.firstElementChild?.append(small);
    }
    body.append(tr);
    return tr;
  };
  let count = 0;
  if (trafficTab === "connections") {
    const connections = history.connections.filter((c) =>
      `${c.metadata.host} ${c.metadata.destinationIP} ${c.metadata.processPath}`
        .toLowerCase()
        .includes(query),
    );
    connections.sort((a, b) =>
      trafficSort.value === "rate"
        ? b.downloadRate + b.uploadRate - (a.downloadRate + a.uploadRate)
        : score(b) - score(a),
    );
    count = connections.length;
    for (const c of connections) {
      const m = c.metadata;
      row(
        [
          m.host ||
            `${m.destinationIP || "Unknown destination"} (domain unknown)`,
          `${formatBytes(c.downloadRate)}/s`,
          `${formatBytes(c.uploadRate)}/s`,
          formatBytes(c.download),
          formatBytes(c.upload),
          formatBytes(total(c)),
        ],
          `${c.chains.includes("vpn") ? "VPN" : c.chains.includes("direct") ? "Direct" : "Other"} · ${c.origin === "lanProxy" ? `LAN proxy · ${m.processPath || "LAN device (no PC process)"}` : m.processPath || "Process unavailable"}${m.processID ? ` · PID ${m.processID}` : ""} · ${m.network.toUpperCase()} · ${m.destinationIP || m.host}:${m.destinationPort}${m.cloaklink ? ` · revision ${m.cloaklink.revision} · ${m.cloaklink.ruleId || "default"}` : " · safeguard / preset"}`,
      );
      if ((c.origin === "lanProxy" || c.origin === "pc") && appMode === "proxy") {
        const picks = document.createElement("div");
        picks.className = "pick-actions";
        for (const [kind, label, known] of [
          ["process", "Pick PID", m.processID > 0 && /^[1-9]\d*$/.test(m.processBirth)],
          ["exe", "Pick EXE", !!m.processPath],
          ["ipCidr", "Pick IP", !!m.destinationIP],
          ["domain", "Pick domain", !!m.host],
        ] as const) {
          const pick = document.createElement("button");
          pick.type = "button";
          pick.textContent = label;
          pick.disabled = busy || !statusKnown || state.phase !== "connected" || state.policy?.confirmed === false || !known;
          pick.addEventListener("click", () => livePick.pickFlow(c, kind));
          picks.append(pick);
        }
        body.lastElementChild?.firstElementChild?.append(picks);
      }
    }
  } else if (trafficTab === "sessions") {
    const sessions = history.sessions.filter((s) =>
      sessionLabel(s).toLowerCase().includes(query),
    );
    sessions.sort((a, b) =>
      trafficSort.value === "recent"
        ? b.startedAt - a.startedAt
        : score(b) - score(a),
    );
    count = sessions.length;
    for (const s of sessions) {
      const tr = row(
        [
          new Date(s.startedAt * 1000).toLocaleString(),
          formatUptime(s.uptimeSeconds),
          formatBytes(s.download),
          formatBytes(s.upload),
          formatBytes(total(s)),
          "",
        ],
          `${s.mode === "proxy" || s.mode === "policy" ? "Proxy mode" : s.mode === "system" ? "VPN mode" : "VPN mode · Selected apps"} · ${s.outcome}${s.outcome === "interrupted" ? " · last checkpoint only" : ""}`,
      );
      const button = document.createElement("button");
      button.textContent = "View domains";
      button.type = "button";
      button.addEventListener("click", () => {
        selectTrafficTab("domains");
        historySession.value = s.id;
        renderTraffic();
      });
      tr.lastElementChild?.append(button);
    }
  } else {
    const domains = new Map<string, DomainUsage>();
    for (const s of history.sessions.filter(
      (s) => historySession.value === "all" || s.id === historySession.value,
    )) {
      for (const d of s.domains) {
        const existing = domains.get(d.destination) || {
          destination: d.destination,
          download: 0,
          upload: 0,
        };
        existing.download += d.download;
        existing.upload += d.upload;
        domains.set(d.destination, existing);
      }
    }
    const filtered = [...domains.values()]
      .filter((d) => d.destination.toLowerCase().includes(query))
      .sort((a, b) => score(b) - score(a));
    count = filtered.length;
    for (const d of filtered)
      row([
        d.destination,
        formatBytes(d.download),
        formatBytes(d.upload),
        formatBytes(total(d)),
      ]);
  }
  const titles = {
    connections: "Live VPN + Direct connections",
    sessions: "VPN session history",
    domains: "Sampled domain history",
  };
  const unavailable =
    trafficTab === "connections" && !!history.error && count === 0;
  element("traffic-caption").textContent = titles[trafficTab];
  element("traffic-summary").textContent = unavailable
    ? "Live connections · unavailable"
    : `${titles[trafficTab]} · ${count} ${trafficTab === "connections" ? "active" : "shown"}${query ? " matching filter" : ""}`;
  element("traffic-empty").hidden = count > 0;
  element("traffic-empty").textContent = unavailable
    ? "Live connections could not be read. Try the history views for previously saved data."
    : history.error && history.sessions.length === 0
      ? "History could not be read. See the warning above."
      : query
        ? "No matches. Try another filter."
        : trafficTab === "connections"
          ? "No active connections observed. Connect and use an application."
          : "No history yet. New VPN sessions will appear here; past usage cannot be recovered.";
}
function selectTrafficTab(tab: typeof trafficTab): void {
  trafficTab = tab;
  trafficSearch.value = "";
  const choices =
    tab === "connections"
      ? [
          ["rate", "Current speed"],
          ["total", "Total data"],
          ["download", "Downloaded"],
          ["upload", "Uploaded"],
        ]
      : tab === "sessions"
        ? [
            ["recent", "Most recent"],
            ["total", "Total data"],
            ["download", "Downloaded"],
            ["upload", "Uploaded"],
          ]
        : [
            ["total", "Total data"],
            ["download", "Downloaded"],
            ["upload", "Uploaded"],
          ];
  trafficSort.replaceChildren(
    ...choices.map(([value, label]) => new Option(label, value)),
  );
  renderTraffic();
}
for (const tab of document.querySelectorAll<HTMLButtonElement>(
  "[data-traffic-tab]",
))
  tab.addEventListener("click", () =>
    selectTrafficTab(tab.dataset.trafficTab as typeof trafficTab),
  );
trafficSearch.addEventListener("input", renderTraffic);
trafficSort.addEventListener("change", renderTraffic);
historySession.addEventListener("change", renderTraffic);
element("clear-history").addEventListener("click", () => {
  if (
    !window.confirm(
      "Permanently delete all saved session and domain history on this PC?",
    )
  )
    return;
  void action(async () => {
    await command<void>("clear_traffic_history");
    history = await command<TrafficHistory>("traffic_history");
  });
});

function showError(error: unknown): void {
  const box = element("error");
  box.textContent = error instanceof Error ? error.message : String(error);
  box.hidden = false;
}
function locked(): boolean {
  return (
    state.phase === "connecting" ||
    state.phase === "connected" ||
    state.phase === "reconnecting"
  );
}
function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const unit = Math.min(
    Math.max(0, Math.floor(Math.log(bytes) / Math.log(1024))),
    units.length - 1,
  );
  const value = bytes / 1024 ** unit;
  return `${value.toLocaleString(undefined, {
    maximumFractionDigits: unit === 0 ? 0 : value < 10 ? 2 : 1,
  })} ${units[unit]}`;
}
function formatUptime(seconds: number): string {
  return [
    Math.floor(seconds / 3600),
    Math.floor(seconds / 60) % 60,
    seconds % 60,
  ]
    .map((part) => String(part).padStart(2, "0"))
    .join(":");
}
function settings(): Settings {
  return {
    host: host.value.trim(),
    user: user.value.trim(),
    port: Number(port.value),
    container: container.value.trim(),
    sni: sni.value.trim(),
    auth: auth.value === "private_key" ? "private_key" : auth.value === "password" ? "password" : "key",
    password: password.value,
    private_key: privateKey.value,
    key_passphrase: keyPassphrase.value,
    apps: [...apps],
    proxy: {
      enabled: proxyEnabled.checked,
      address: proxyAddress.value === "auto" ? "" : proxyAddress.value,
      socksPort: Number(proxySocksPort.value),
      httpPort: Number(proxyHttpPort.value),
      username: proxyUser.value,
      password: proxyPassword.value,
    },
  };
}
function renderApps(): void {
  const list = element("app-list");
  list.replaceChildren();
  for (const path of apps) {
    const item = document.createElement("li");
    const details = document.createElement("div");
    details.className = "app-details";
    const name = document.createElement("strong");
    name.textContent = path.split(/[\\/]/).pop() || path;
    const location = document.createElement("small");
    location.textContent = path;
    location.title = path;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "remove-app";
    remove.textContent = "×";
    remove.setAttribute("aria-label", `Remove ${name.textContent}`);
    remove.addEventListener("click", () => {
      apps = apps.filter((app) => app !== path);
      render();
      if (desktop) void saveApps().catch(showError);
    });
    details.append(name, location);
    item.append(details, remove);
    list.append(item);
  }
  element("app-count").textContent = String(apps.length);
  element("empty-apps").hidden = apps.length > 0;
}
function render(): void {
  const unavailable = busy || !initialized || (desktop && !statusKnown);
  const vpnPanelActive = appMode === "vpn";
  const proxyModeActive = appMode === "proxy";
  const proxyRequired = proxyModeActive || proxyEnabled.checked;
  const reconnecting = state.phase === "reconnecting";
  element<HTMLFieldSetElement>("settings-fields").disabled =
    unavailable || locked();
  element<HTMLFieldSetElement>("routing-fields").disabled =
    unavailable || locked();
  const proxyFields = element<HTMLFieldSetElement>("proxy-fields");
  proxyFields.disabled =
    unavailable ||
    state.phase === "connecting" ||
    (proxyModeActive && locked());
  proxyToggle.hidden = proxyModeActive;
  proxyOptions.hidden = !proxyRequired;
  proxyOptions.disabled = !proxyRequired;
  for (const input of [proxyEnabled, proxySocksPort, proxyHttpPort, proxyUser, proxyPassword])
    input.disabled = locked();
  proxyAddress.disabled =
    unavailable ||
    state.phase === "connecting" ||
    state.phase === "reconnecting" ||
    (proxyModeActive && locked());
  refreshAdapters.disabled =
    unavailable ||
    state.phase === "connecting" ||
    state.phase === "reconnecting" ||
    (proxyModeActive && locked());
  applyProxyAdapter.hidden = state.phase !== "connected" || proxyModeActive;
  applyProxyAdapter.disabled =
    unavailable || !proxyEnabled.checked || proxyModeActive;
  proxyAdapterHint.textContent = proxyModeActive
    ? "Disconnect before changing proxy settings in Proxy mode. Listener and adapter settings are locked while Proxy mode is active."
    : "Apply while connected without stopping the VPN. Devices must reconnect to the new proxy address. Automatic uses the default route at connect/apply time.";
  element("proxy-title").textContent = proxyModeActive
    ? "LAN proxy settings"
    : "Share with your LAN";
  element("proxy-panel-tag").textContent = proxyModeActive
    ? "REQUIRED · PROXY MODE"
    : "OPTIONAL · VPN MODE";
  element("proxy-panel-copy").textContent = proxyModeActive
    ? "Required for Proxy mode. SOCKS5 and HTTP listeners bind to the selected private LAN adapter. Routed proxy connections use the VPN; Passthrough uses this PC’s network."
    : "SOCKS5 and HTTP access for devices on your router. Both use the VPN and are available in VPN mode.";
  const selectedAddress = proxyAddress.value === "auto" ? "" : proxyAddress.value;
  const nic = lanInterfaces.find((item) =>
    selectedAddress ? item.address === selectedAddress : item.isDefault,
  );
  element("proxy-subnet").textContent = nic
    ? `${nic.name} · ${nic.address}. Only ${nic.subnet} may connect.`
    : "No private LAN address available. Refresh or choose Ethernet / Wi-Fi.";
  proxyHttpPort.setCustomValidity(
    proxyRequired && proxyHttpPort.value === proxySocksPort.value
      ? "Choose different HTTP and SOCKS5 ports."
      : "",
  );
  element("proxy-endpoints").hidden = !state.proxy;
  if (state.proxy) {
    element("proxy-socks-endpoint").textContent =
      `socks5h://${state.proxy.address}:${state.proxy.socksPort}`;
    element("proxy-http-endpoint").textContent =
      `http://${state.proxy.address}:${state.proxy.httpPort}`;
  }
  provision.disabled = unavailable || locked() || !consent.checked;
  element("password-field").hidden = auth.value !== "password";
  element("private-key-field").hidden = auth.value !== "private_key";
  vpnModePanel.hidden = !vpnPanelActive;
  proxyModePanel.hidden = vpnPanelActive;
  livePickPanel.hidden = vpnPanelActive;
  for (const button of modeButtons) {
    const active = button.dataset.appMode === appMode;
    button.setAttribute("aria-pressed", String(active));
    button.disabled = unavailable || locked();
  }
  modeDescription.textContent = vpnPanelActive
    ? "Entire PC or selected apps use the VPN. Optional LAN proxy sharing."
    : "Proxy server only on your LAN. No PC traffic is captured. Routed goes through VPN; Passthrough uses this PC’s network.";
  element("apps-section").hidden = vpnScope !== "apps";
  for (const radio of modes) radio.checked = radio.value === vpnScope;
  const titles = {
    disconnected: "Disconnected",
    connecting: "Connecting",
    connected: "Connected",
    reconnecting: "Reconnecting",
    error: "Connection error",
  };
  element("status-title").textContent = titles[state.phase];
  element("status-dot").dataset.phase = state.phase;
  element("status-message").textContent = state.message;
  element("profile-badge").textContent = state.profileReady
    ? "Profile ready"
    : "Profile not ready";
  connect.replaceChildren(
    document.createTextNode(
      state.phase === "connecting"
        ? "Connecting…"
        : reconnecting
          ? busy
            ? "Stopping…"
            : "Stop"
          : state.phase === "connected"
            ? "Disconnect"
            : "Connect",
    ),
  );
  const arrow = document.createElement("span");
  arrow.textContent = locked() ? "↙" : "↗";
  arrow.setAttribute("aria-hidden", "true");
  connect.append(arrow);
  connect.disabled =
    unavailable ||
    (!locked() &&
      (!state.profileReady ||
        (vpnPanelActive &&
          vpnScope === "apps" &&
          apps.length === 0 &&
          !proxyEnabled.checked)));
  element("connection-hint").textContent = reconnecting
    ? "Retrying automatically until you stop."
    : state.phase === "connected"
      ? proxyModeActive
        ? "Proxy mode: rules choose Routed or Passthrough for new proxy connections. No PC traffic is captured."
        : vpnScope === "apps"
          ? apps.length === 0
            ? "LAN proxies use the tunnel. This PC's apps stay direct."
            : "Selected applications use the tunnel. LAN stays local."
          : "VPN mode: every app uses the tunnel. LAN stays local."
      : state.phase === "connecting"
        ? "Negotiating the tunnel. Setup may take up to 90 seconds."
        : proxyModeActive
          ? "Proxy listeners are not running."
          : "Your connection is not being tunneled.";
  const traffic = state.phase === "connected" ? state.traffic : null;
  element("session-stats").hidden = !traffic;
  if (traffic) {
    element("uptime").textContent = formatUptime(traffic.uptimeSeconds);
    element("download-rate").textContent =
      `${formatBytes(traffic.downloadBytesPerSecond)}/s`;
    element("upload-rate").textContent =
      `${formatBytes(traffic.uploadBytesPerSecond)}/s`;
    element("download-total").textContent = formatBytes(traffic.downloadBytes);
    element("upload-total").textContent = formatBytes(traffic.uploadBytes);
  }
  renderApps();
  renderTraffic();
  livePick.context(
    state.phase === "connected" && appMode === "proxy",
    desktop &&
      statusKnown &&
      !unavailable &&
      state.phase !== "connecting" &&
      state.phase !== "reconnecting" &&
      appMode === "proxy",
    history.connections,
  );
}
async function command<T>(
  name: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (!desktop) throw new Error("Preview only — open desktop app to connect");
  return invoke<T>(name, args);
}
function applyStatus(next: Status): void {
  state = next;
  statusKnown = true;
  if (locked()) {
    appMode = next.mode === "proxy" ? "proxy" : "vpn";
    if (next.mode === "apps" || next.mode === "system") vpnScope = next.mode;
    if (next.mode === "apps") apps = [...next.apps];
  }
  if (!serverPanelTouched) serverDetails.open = !next.profileReady;
  render();
}
async function poll(): Promise<void> {
  if (!desktop || polling || busy || !initialized) return;
  polling = true;
  try {
    applyStatus(await command<Status>("status"));
    try {
      history = await command<TrafficHistory>("traffic_history");
    } catch (error) {
      history = {
        connections: [],
        sessions: [],
        error: `History unavailable: ${String(error)}`,
      };
    }
    try {
      await livePick.refresh();
    } catch (error) {
      // A policy read failure locks policy edits, not a healthy tunnel's Disconnect.
      showError(error);
    }
    render();
  } catch (error) {
    statusKnown = false;
    history.connections = [];
    history.error =
      "Connection status unavailable. Live traffic is not current.";
    showError(error);
    render();
  } finally {
    polling = false;
  }
}
async function action(work: () => Promise<void>): Promise<void> {
  if (busy) return;
  busy = true;
  element("error").hidden = true;
  render();
  // Wait for an in-flight status read before mutating backend state.
  while (polling) await new Promise((resolve) => setTimeout(resolve, 25));
  try {
    await work();
  } catch (error) {
    showError(error);
  } finally {
    busy = false;
    render();
  }
}
function saveSettings(snapshot = settings()): Promise<void> {
  // Serialized snapshots prevent slow saves from overwriting newer edits.
  const task = saveQueue
    .catch(() => undefined)
    .then(() =>
      command<void>("save_settings", {
        settings: snapshot,
      }),
    );
  saveQueue = task;
  return task;
}
function saveApps(snapshot = [...apps]): Promise<void> {
  const task = saveQueue
    .catch(() => undefined)
    .then(() => command<void>("save_apps", { apps: snapshot }));
  saveQueue = task;
  return task;
}
function displayMetadata(data: Metadata): void {
  element("server-ip").textContent = data.serverIp;
  element("cloak-port").textContent = String(data.cloakPort);
  element("server-sni").textContent = data.sni;
  element("server-container").textContent = data.container;
  element("metadata").hidden = false;
}
async function serverAction(create: boolean): Promise<void> {
  if (
    !form.reportValidity() ||
    (appMode === "vpn" && !proxyForm.reportValidity())
  )
    return;
  const snapshot = settings();
  if (!snapshot.host || !snapshot.user || !snapshot.container) {
    showError("Enter a host, SSH user, and container.");
    return;
  }
  if (create && !consent.checked) return;
  clearTimeout(saveTimer);
  await action(async () => {
    await saveSettings(snapshot);
    const data = await command<Metadata>(
      create ? "provision" : "inspect_server",
      create
        ? { settings: snapshot, allowCreate: true }
        : { settings: snapshot },
    );
    displayMetadata(data);
    if (create) consent.checked = false;
    applyStatus(await command<Status>("status"));
  });
}
form.addEventListener("submit", (event) => {
  event.preventDefault();
  void serverAction(false);
});
provision.addEventListener("click", () => {
  void serverAction(true);
});
consent.addEventListener("change", render);
for (const radio of modes)
  radio.addEventListener("change", () => {
    vpnScope = radio.value === "apps" ? "apps" : "system";
    persistMode();
    render();
  });
for (const button of modeButtons)
  button.addEventListener("click", () => {
    if (locked()) return;
    appMode = button.dataset.appMode === "proxy" ? "proxy" : "vpn";
    persistMode();
    render();
  });
for (const input of [host, user, port, container, sni, auth, password, privateKey, keyPassphrase]) {
  input.addEventListener("input", () => {
    settingsVersion++;
    element("metadata").hidden = true;
    consent.checked = false;
    render();
    if (!desktop) return;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      if (form.checkValidity() && proxyForm.checkValidity())
        void saveSettings().catch(showError);
    }, 450);
  });
}
proxyForm.addEventListener("submit", (event) => event.preventDefault());
async function refreshInterfaces(): Promise<void> {
  const selected = proxyAddress.value || "auto";
  lanInterfaces = await command<LanInterface[]>("lan_interfaces");
  const defaultNic = lanInterfaces.find((nic) => nic.isDefault);
  proxyAddress.replaceChildren(new Option(
    defaultNic ? `Automatic — ${defaultNic.name} (default route)` : "Automatic — default route unavailable", "auto"));
  for (const nic of lanInterfaces)
    proxyAddress.add(new Option(`${nic.name} · ${nic.address}${nic.isDefault ? " · default route" : ""}`, nic.address));
  if (
    selected !== "auto" &&
    !lanInterfaces.some((nic) => nic.address === selected)
  )
    proxyAddress.add(new Option(`${selected} — unavailable`, selected));
  proxyAddress.value = selected;
  render();
}
element("refresh-adapters").addEventListener("click", () => {
  void action(refreshInterfaces);
});
element("apply-proxy-adapter").addEventListener("click", () => {
  void action(async () => {
    try {
      applyStatus(await command<Status>("change_proxy_interface", {
        address: proxyAddress.value === "auto" ? "" : proxyAddress.value,
      }));
    } finally {
      applyStatus(await command<Status>("status"));
    }
  });
});
for (const input of [
  proxyEnabled,
  proxyAddress,
  proxySocksPort,
  proxyHttpPort,
  proxyUser,
  proxyPassword,
]) {
  input.addEventListener("input", () => {
    settingsVersion++;
    // An unfinished port edit must not prevent switching the servers off.
    if (input === proxyEnabled && !proxyEnabled.checked) {
      for (const port of [proxySocksPort, proxyHttpPort]) {
        if (!port.checkValidity()) port.value = port.defaultValue;
      }
    }
    render();
    if (!desktop || locked()) return;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      if (form.checkValidity() && proxyForm.checkValidity())
        void saveSettings().catch(showError);
    }, 450);
  });
}
element("add-apps").addEventListener("click", () => {
  void action(async () => {
    const picked = await command<string[]>("pick_apps");
    const seen = new Set(apps.map((path) => path.toLowerCase()));
    for (const path of picked)
      if (/\.exe$/i.test(path) && !seen.has(path.toLowerCase())) {
        apps.push(path);
        seen.add(path.toLowerCase());
      }
    await saveApps();
  });
});
connect.addEventListener("click", () => {
  if (!locked() && (!form.reportValidity() || !proxyForm.reportValidity()))
    return;
  void action(async () => {
    clearTimeout(saveTimer);
    const disconnecting = locked();
    if (!disconnecting) {
      await saveSettings();
      state = {
        ...state,
        phase: "connecting",
        message:
          appMode === "proxy"
            ? "Starting Cloak, OpenVPN, and LAN proxy listeners…"
            : "Starting Cloak, OpenVPN, and application routing…",
        reconnect: null,
      };
      render();
    }
    const connectMode: Mode = appMode === "proxy" ? "proxy" : vpnScope;
    try {
      applyStatus(
        await command<Status>(
          disconnecting ? "disconnect" : "connect",
          disconnecting
            ? undefined
            : {
                mode: connectMode,
                apps:
                  appMode === "vpn" && vpnScope === "apps" ? [...apps] : [],
              },
        ),
      );
    } finally {
      applyStatus(await command<Status>("status"));
      history = await command<TrafficHistory>("traffic_history");
      await livePick.refresh();
      renderTraffic();
    }
  });
});
async function initialize(): Promise<void> {
  element("preview").hidden = desktop;
  render();
  if (desktop) {
    const version = settingsVersion;
    try {
      const saved = await command<Settings>("load_settings");
      if (version === settingsVersion) {
        host.value = saved.host;
        user.value = saved.user;
        port.value = String(saved.port);
        container.value = saved.container;
        sni.value = saved.sni;
        auth.value = saved.auth;
        password.value = saved.password;
        privateKey.value = saved.private_key;
        keyPassphrase.value = saved.key_passphrase;
        apps = [...saved.apps];
        proxyEnabled.checked = saved.proxy.enabled;
        proxySocksPort.value = String(saved.proxy.socksPort);
        proxyHttpPort.value = String(saved.proxy.httpPort);
        proxyUser.value = saved.proxy.username;
        proxyPassword.value = saved.proxy.password;
        // Keep an unavailable saved address visible; never silently change the listener's LAN.
        if (saved.proxy.address) {
          proxyAddress.add(
            new Option(
              `${saved.proxy.address} — unavailable`,
              saved.proxy.address,
            ),
          );
          proxyAddress.value = saved.proxy.address;
        } else {
          proxyAddress.value = "auto";
        }
      }
    } catch (error) {
      showError(error);
    }
    try {
      await refreshInterfaces();
    } catch (error) {
      showError(error);
    }
  }
  initialized = true;
  render();
  await poll();
  window.setInterval(() => {
    void poll();
  }, 2000);
}
void initialize();
