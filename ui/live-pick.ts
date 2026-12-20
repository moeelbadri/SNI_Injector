export type Route = "vpn" | "direct";
type Match = {
  exe?: string;
  process?: { pid: number; birth: string };
  ipCidr?: string;
  domain?: string;
  wildcard?: string;
};
type Rule = { id: string; enabled: boolean; route: Route; match: Match };
type Policy = { default: Route; rules: Rule[] };
type Active = {
  session: string;
  revision: string;
  confirmed: boolean;
  policy: Policy;
};
type PolicyView = {
  saved: { revision: string; policy: Policy };
  active: Active | null;
  saveError: string | null;
};
type Process = {
  pid: number;
  name: string;
  path: string | null;
  birth: string | null;
};
export type Flow = {
  origin: string;
  chains: string[];
  metadata: {
    host: string;
    destinationIP: string;
    destinationPort: string;
    processPath: string;
    processID: number;
    processBirth: string;
    network: string;
    cloaklink: { revision: string; ruleId: string; route: Route } | null;
  };
};
type Command = <T>(name: string, args?: Record<string, unknown>) => Promise<T>;

const el = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;
const text = (tag: string, value: string, className = "") => {
  const node = document.createElement(tag);
  node.textContent = value;
  node.className = className;
  return node;
};
const routeName = (route: Route) =>
  route === "vpn" ? "Routed" : "Passthrough";
const label = (rule: Rule) =>
  Object.entries(rule.match)
    .map(([key, value]) =>
      key === "process"
        ? `PID ${(value as Match["process"])!.pid} · instance ${(value as Match["process"])!.birth}`
        : `${key}: ${value}`,
    )
    .join(" + ");

export class LivePick {
  private view: PolicyView | null = null;
  private draft: Policy = { default: "direct", rules: [] };
  private base: {
    session?: string;
    revision: string;
    savedRevision: string;
  } | null = null;
  private dirty = false;
  private connected = false;
  private available = false;
  private policyKnown = false;
  private processes: Process[] = [];
  private flows: Flow[] = [];
  private processSignature = "";
  private ruleSignature = "";

  constructor(
    private command: Command,
    private action: (work: () => Promise<void>) => Promise<void>,
  ) {
    el("refresh-processes").addEventListener(
      "click",
      () =>
        void this.action(async () => {
          try {
            this.processes = await this.command<Process[]>("list_processes");
          } catch (error) {
            this.processes = [];
            el("process-note").textContent =
              "Process snapshot unavailable. Refresh to retry.";
            this.renderProcesses();
            throw error;
          }
          el("process-note").textContent =
            `Snapshot of ${this.processes.length} processes · refresh after starting or closing an app.`;
          this.renderProcesses();
        }),
    );
    el("process-search").addEventListener("input", () =>
      this.renderProcesses(),
    );
    el("pick-kind").addEventListener("change", () => this.render());
    el("pick-form").addEventListener("submit", (event) => {
      event.preventDefault();
      if (!this.available) return;
      const kind = el<HTMLSelectElement>("pick-kind").value;
      const value = el<HTMLInputElement>("pick-value").value.trim();
      const match: Match =
        kind === "domain" && value.startsWith("*.")
          ? { wildcard: value }
          : { [kind]: value };
      this.add(match);
    });
    el("pick-exe").addEventListener(
      "click",
      () =>
        void this.action(async () => {
          for (const path of await this.command<string[]>("pick_apps")) {
            el<HTMLInputElement>("pick-value").value = path;
            this.add({ exe: path });
          }
        }),
    );
    for (const input of document.querySelectorAll<HTMLInputElement>(
      'input[name="policy-default"]',
    ))
      input.addEventListener("change", () => {
        this.draft.default = input.value as Route;
        this.edit();
      });
    el("policy-discard").addEventListener("click", () => {
      this.dirty = false;
      this.reset();
      this.render();
    });
    el("policy-apply").addEventListener("click", () => void this.apply(false));
    el("policy-save").addEventListener("click", () => void this.apply(true));
  }

  async refresh(): Promise<void> {
    this.policyKnown = false;
    const previousSession = this.view?.active?.session;
    this.view = await this.command<PolicyView>("get_policy");
    this.policyKnown = true;
    if (previousSession !== this.view.active?.session) {
      el("policy-result").textContent = this.view.active
        ? "New proxy session. Check the live rule revision above; previous-session apply results no longer apply."
        : "Disconnected. Session-only routing changes have ended; saved rules remain available in Proxy mode.";
    }
    if (!this.dirty) this.reset();
    this.render();
  }

  context(connected: boolean, available: boolean, flows: Flow[]): void {
    this.connected = connected;
    this.available =
      available &&
      this.policyKnown &&
      !!this.view &&
      (!connected || this.view.active?.confirmed === true);
    this.flows = flows;
    this.render();
  }

  private reset(): void {
    if (!this.view) return;
    const active = this.view.active;
    const policy = active?.policy ?? this.view.saved.policy;
    if (JSON.stringify(policy) !== JSON.stringify(this.draft))
      this.draft = structuredClone(policy);
    this.base = {
      session: active?.session,
      revision: active?.revision ?? this.view.saved.revision,
      savedRevision: this.view.saved.revision,
    };
  }

  private edit(): void {
    this.dirty = true;
    el("policy-result").textContent = "Draft changed — no routing changes yet.";
    this.render();
  }

  private add(match: Match): void {
    if (match.ipCidr && !match.ipCidr.includes("/"))
      match.ipCidr += match.ipCidr.includes(":") ? "/128" : "/32";
    this.draft.rules.unshift({
      id: crypto.randomUUID(),
      enabled: true,
      route: el<HTMLSelectElement>("pick-route").value as Route,
      match,
    });
    this.edit();
  }

  private async apply(save: boolean): Promise<void> {
    if (!this.available || !this.base) return;
    const base = { ...this.base };
    const policy = structuredClone(this.draft);
    await this.action(async () => {
      el("policy-result").textContent = this.connected
        ? "Waiting for engine acknowledgement…"
        : "Saving rules…";
      try {
        const result = this.connected
          ? await this.command<PolicyView>("apply_policy", {
              policy,
              session: base.session,
              baseRevision: base.revision,
              ...(save ? { saveRevision: base.savedRevision } : {}),
            })
          : await this.command<PolicyView>("save_policy", {
              policy,
              baseRevision: base.savedRevision,
            });
        this.view = result;
        this.dirty = false;
        this.reset();
        el("policy-result").textContent = result.saveError
          ? `Applied, but NOT saved: ${result.saveError}`
          : this.connected
            ? `Engine acknowledged revision ${result.active?.revision}. ${save ? "Saved for Proxy mode reconnects." : "Session only — not saved."} Existing connections keep their routes.`
            : "Saved. Choose Proxy mode when connecting to use these rules.";
      } catch (error) {
        el("policy-result").textContent =
          `Request failed: ${String(error)}. Check policy state before retrying; no automatic retry was sent.`;
        throw error;
      } finally {
        // Recover confirmation state after uncertain acknowledgements. Never retry.
        try {
          await this.refresh();
        } catch {
          this.available = false;
          this.render();
        }
      }
    });
  }

  private button(
    title: string,
    run: () => void,
    disabled = false,
  ): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = title;
    if (title === "↑") button.setAttribute("aria-label", "Move rule up");
    button.disabled = !this.available || this.stale || disabled;
    button.addEventListener("click", run);
    return button;
  }

  pickFlow(flow: Flow, kind: "process" | "exe" | "ipCidr" | "domain"): void {
    if (
      !this.available ||
      this.stale ||
      (flow.origin !== "lanProxy" && flow.origin !== "pc")
    )
      return;
    const m = flow.metadata;
    if (kind === "process") {
      if (m.processID > 0 && /^[1-9]\d*$/.test(m.processBirth))
        this.add({ process: { pid: m.processID, birth: m.processBirth } });
    } else {
      const value =
        kind === "exe"
          ? m.processPath
          : kind === "ipCidr"
            ? m.destinationIP
            : m.host;
      if (value) this.add({ [kind]: value });
    }
    el("live-pick").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  private renderProcesses(): void {
    const query = el<HTMLInputElement>("process-search")
      .value.trim()
      .toLowerCase();
    const signature = JSON.stringify([
      this.processes,
      query,
      this.available,
      this.stale,
    ]);
    if (signature === this.processSignature) return;
    this.processSignature = signature;
    const list = el("process-list");
    list.replaceChildren();
    for (const p of this.processes.filter((p) =>
      `${p.pid} ${p.name} ${p.path ?? ""}`.toLowerCase().includes(query),
    )) {
      const row = text("li", "", "pick-row");
      const info = text("div", "");
      info.append(
        text("strong", `${p.name} · ${p.pid}`),
        text(
          "small",
          p.path ?? "Path unavailable — protected or exited process",
        ),
      );
      const actions = text("div", "", "pick-actions");
      actions.append(
        this.button(
          "Pick PID",
          () => this.add({ process: { pid: p.pid, birth: p.birth! } }),
          !p.birth || p.pid === 0,
        ),
        this.button("Pick EXE", () => this.add({ exe: p.path! }), !p.path),
      );
      row.append(info, actions);
      list.append(row);
    }
    if (!list.children.length)
      list.append(
        text(
          "li",
          this.processes.length
            ? "No matching processes."
            : "Refresh to list running processes, including idle apps.",
          "hint",
        ),
      );
  }

  private get stale(): boolean {
    const active = this.view?.active;
    return (
      !!this.base &&
      (this.base.session !== active?.session ||
        (active
          ? this.base.revision !== active.revision
          : this.base.savedRevision !== this.view?.saved.revision))
    );
  }

  private render(): void {
    const active = this.view?.active;
    const stale = this.stale;
    const pidRules = this.draft.rules.some((r) => !!r.match.process);
    el("policy-state").textContent = active
      ? active.confirmed
        ? `LIVE · revision ${active.revision} · ${this.dirty ? "unapplied draft" : "engine confirmed"}`
        : "UNCONFIRMED · reconnect before applying more changes"
      : `SAVED · revision ${this.view?.saved.revision ?? "—"} · ${this.dirty ? "unsaved draft" : "used by Proxy mode"}`;
    el("policy-warning").hidden =
      !stale && !pidRules && active?.confirmed !== false;
    el("policy-warning").textContent =
      active?.confirmed === false
        ? "The last engine response was uncertain. Do not retry. Reconnect to restore a confirmed policy."
        : stale
          ? "The session or policy changed. Discard this draft and reload before applying."
          : "PID rules are session-only. Remove all PID rules before saving the whole policy; saving never drops them silently.";
    el<HTMLFieldSetElement>("pick-fields").disabled = !this.available || stale;
    el<HTMLButtonElement>("refresh-processes").disabled = !this.available;
    el<HTMLButtonElement>("policy-apply").disabled =
      !this.available || !this.connected || !this.dirty || stale;
    el<HTMLButtonElement>("policy-save").disabled =
      !this.available || pidRules || stale;
    el<HTMLButtonElement>("policy-save").textContent = this.connected
      ? "Apply & save"
      : "Save rules";
    el<HTMLButtonElement>("policy-discard").disabled =
      !this.view || !this.available;
    for (const input of document.querySelectorAll<HTMLInputElement>(
      'input[name="policy-default"]',
    )) {
      input.disabled = !this.available || stale;
      input.checked = input.value === this.draft.default;
    }
    const kind = el<HTMLSelectElement>("pick-kind").value;
    el<HTMLInputElement>("pick-value").disabled = kind === "process";
    el<HTMLInputElement>("pick-value").required = kind !== "process";
    el("pick-exe").hidden = kind !== "exe";
    el<HTMLInputElement>("pick-value").placeholder =
      kind === "domain"
        ? "example.com or *.example.com"
        : kind === "ipCidr"
          ? "203.0.113.9 or 203.0.113.0/24"
          : kind === "process"
            ? "Pick an instance below"
            : "C:\\Apps\\app.exe";
    el<HTMLButtonElement>("pick-add").disabled = kind === "process";
    el("pick-help").textContent =
      kind === "process"
        ? "Use Pick PID below or on a live connection. PID + creation time targets only that process instance. LAN devices have no local process identity; use domain or IP rules for them."
        : kind === "domain"
          ? "Exact domain or *.example.com. Wildcards match subdomains, not the apex. DNS attribution may be unavailable."
          : kind === "ipCidr"
            ? "One IP address or a CIDR subnet. Applies to all matching apps."
            : "Full executable path. Applies to every matching process, including future launches.";
    const signature = JSON.stringify([this.draft.rules, this.available, stale]);
    if (signature !== this.ruleSignature) {
      this.ruleSignature = signature;
      const rules = el("policy-rules");
      rules.replaceChildren();
      this.draft.rules.forEach((rule, index) => {
        const row = text("li", "", "pick-row");
        const info = text("div", "");
        info.append(
          text(
            "strong",
            `${index + 1}. ${routeName(rule.route)}${!rule.enabled ? " · disabled" : ""}${rule.match.process ? " · session only" : ""}`,
          ),
          text("small", label(rule)),
        );
        const actions = text("div", "", "pick-actions");
        actions.append(
          this.button(
            rule.enabled ? "Disable" : "Enable",
            () => {
              rule.enabled = !rule.enabled;
              this.edit();
            },
            stale,
          ),
          this.button(
            rule.route === "vpn" ? "→ Passthrough" : "→ Routed",
            () => {
              rule.route = rule.route === "vpn" ? "direct" : "vpn";
              this.edit();
            },
            stale,
          ),
          this.button(
            "↑",
            () => {
              [this.draft.rules[index - 1], this.draft.rules[index]] = [
                rule,
                this.draft.rules[index - 1]!,
              ];
              this.edit();
            },
            index === 0 || stale,
          ),
          this.button(
            "Remove",
            () => {
              this.draft.rules.splice(index, 1);
              this.edit();
            },
            stale,
          ),
        );
        row.append(info, actions);
        rules.append(row);
      });
      if (!rules.children.length)
        rules.append(
          text(
            "li",
            "No rules. Unmatched connections use the default route.",
            "hint",
          ),
        );
    }
    el("live-count").textContent =
      `${this.flows.filter((f) => f.origin === "lanProxy" || f.origin === "pc").length} LAN proxy flows observed`;
    this.renderProcesses();
  }
}
