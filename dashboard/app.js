let cachedAuditEvents = [];
let cachedPolicies = [];

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function pill(text, kind = "neutral") {
  return `<span class="pill pill-${kind}">${escapeHtml(text)}</span>`;
}

function decisionKind(decision) {
  if (
    decision === "ALLOW" ||
    decision === "COMPLIANT" ||
    decision === "ORDINARY" ||
    decision === "completed" ||
    decision === "RESOLVED"
  ) {
    return "ok";
  }
  if (
    decision === "REQUIRE_APPROVAL" ||
    decision === "PENDING" ||
    decision === "APPROVAL_REQUIRED"
  ) {
    return "warn";
  }
  return "danger";
}

function switchView(viewName) {
  document.querySelectorAll(".view").forEach((el) => el.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach((el) => el.classList.remove("active"));
  const targetView = document.getElementById(`view-${viewName}`);
  const targetNav = document.querySelector(`.nav-item[data-view="${viewName}"]`);
  if (targetView) targetView.classList.add("active");
  if (targetNav) targetNav.classList.add("active");
}

function toggleSidebar() {
  document.getElementById("app-shell").classList.toggle("collapsed");
}

function toggleTheme() {
  document.body.classList.toggle("dark");
  localStorage.setItem("secenv_theme", document.body.classList.contains("dark") ? "dark" : "light");
}

if (localStorage.getItem("secenv_theme") === "dark") {
  document.body.classList.add("dark");
}

function renderComplianceGauge(auditSummary) {
  const total = auditSummary.total_events || 0;
  const ordinary = auditSummary.ordinary_events || 0;
  const violations = auditSummary.policy_violations || 0;
  const incidents = auditSummary.security_incidents || 0;

  const rate = total > 0 ? Math.round((ordinary / total) * 1000) / 10 : 100;
  const radius = 84;
  const circumference = Math.PI * radius;
  const offset = circumference * (1 - Math.min(100, Math.max(0, rate)) / 100);

  document.getElementById("compliance-gauge").innerHTML = `
    <svg width="220" height="130" viewBox="0 0 220 130">
      <path d="M 26 112 A 84 84 0 0 1 194 112" fill="none" stroke="var(--surface-alt)" stroke-width="14" stroke-linecap="round"/>
      <path d="M 26 112 A 84 84 0 0 1 194 112" fill="none" stroke="var(--brand)" stroke-width="14" stroke-linecap="round"
        stroke-dasharray="${circumference.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"/>
      <text x="110" y="96" text-anchor="middle" font-size="28" font-weight="700" fill="var(--text)">${rate}%</text>
      <text x="110" y="118" text-anchor="middle" font-size="11" fill="var(--muted)">Compliant Actions</text>
    </svg>
  `;

  document.getElementById("compliance-note").textContent =
    total === 0
      ? "No events recorded yet. Run an evaluation or sandbox task to observe live telemetry."
      : `${ordinary} of ${total} persisted events complied with security policy.`;
  document.getElementById("g-ordinary").textContent = ordinary;
  document.getElementById("g-violations").textContent = violations;
  document.getElementById("g-incidents").textContent = incidents;
}

function renderCategoryChart(monSummary) {
  const container = document.getElementById("category-chart");
  const counts = monSummary.events_by_category || {};
  const entries = Object.entries(counts);

  if (!entries.length) {
    container.innerHTML = `<div class="muted" style="padding:2.5rem 0;text-align:center;">No runtime events in current session yet.</div>`;
    return;
  }

  const maxVal = Math.max(...entries.map(([, v]) => v), 1);
  const width = 520;
  const height = 180;
  const barSlot = width / entries.length;
  const barWidth = Math.min(34, barSlot * 0.55);

  const bars = entries
    .map(([label, val], idx) => {
      const barH = Math.max(6, (val / maxVal) * 118);
      const x = idx * barSlot + (barSlot - barWidth) / 2;
      const y = 140 - barH;
      const shortLabel = label.replace("_", " ").slice(0, 11);
      return `
        <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barWidth.toFixed(1)}" height="${barH.toFixed(1)}" rx="6" fill="var(--brand)"/>
        <text x="${(x + barWidth / 2).toFixed(1)}" y="${(y - 6).toFixed(1)}" text-anchor="middle" font-size="11" font-weight="600" fill="var(--text)">${val}</text>
        <text x="${(x + barWidth / 2).toFixed(1)}" y="162" text-anchor="middle" font-size="10" fill="var(--muted)">${escapeHtml(shortLabel)}</text>
      `;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" width="100%" height="185">
      <line x1="0" y1="140" x2="${width}" y2="140" stroke="var(--border)" stroke-width="1"/>
      ${bars}
    </svg>
  `;
}

function renderTimelineChart(events) {
  const container = document.getElementById("timeline-chart");
  if (!events.length) {
    container.innerHTML = `<div class="muted" style="padding:2.5rem 0;text-align:center;">No audit activity timeline to plot yet.</div>`;
    return;
  }

  const ordered = [...events].reverse();
  const bucketCount = Math.min(8, ordered.length);
  const bucketSize = Math.ceil(ordered.length / bucketCount);
  const points = [];
  for (let i = 0; i < ordered.length; i += bucketSize) {
    const slice = ordered.slice(i, i + bucketSize);
    const total = slice.length;
    const viol = slice.filter((e) => e.classification !== "ORDINARY").length;
    const label = slice[slice.length - 1].timestamp.slice(11, 19);
    points.push({ total, viol, label });
  }

  const width = 760;
  const height = 185;
  const padX = 36;
  const usableW = width - padX * 2;
  const maxVal = Math.max(...points.map((p) => p.total), 1);

  const coords = points.map((p, idx) => {
    const x = points.length === 1 ? width / 2 : padX + (idx / (points.length - 1)) * usableW;
    const yTotal = 145 - (p.total / maxVal) * 110;
    const yViol = 145 - (p.viol / maxVal) * 110;
    return { ...p, x, yTotal, yViol };
  });

  const lineTotal = coords.map((c) => `${c.x.toFixed(1)},${c.yTotal.toFixed(1)}`).join(" ");
  const areaTotal = `${coords[0].x.toFixed(1)},145 ${lineTotal} ${coords[coords.length - 1].x.toFixed(1)},145`;
  const lineViol = coords.map((c) => `${c.x.toFixed(1)},${c.yViol.toFixed(1)}`).join(" ");

  const dotsAndLabels = coords
    .map(
      (c) => `
      <circle cx="${c.x.toFixed(1)}" cy="${c.yTotal.toFixed(1)}" r="4" fill="var(--brand)"/>
      <circle cx="${c.x.toFixed(1)}" cy="${c.yViol.toFixed(1)}" r="3.5" fill="var(--danger)"/>
      <text x="${c.x.toFixed(1)}" y="168" text-anchor="middle" font-size="10" fill="var(--muted)">${escapeHtml(c.label)}</text>
    `
    )
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" width="100%" height="185">
      <defs>
        <linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--brand)" stop-opacity="0.25"/>
          <stop offset="100%" stop-color="var(--brand)" stop-opacity="0.02"/>
        </linearGradient>
      </defs>
      <line x1="${padX}" y1="145" x2="${width - padX}" y2="145" stroke="var(--border)" stroke-width="1"/>
      <polygon points="${areaTotal}" fill="url(#areaGrad)"/>
      <polyline points="${lineTotal}" fill="none" stroke="var(--brand)" stroke-width="2.5"/>
      <polyline points="${lineViol}" fill="none" stroke="var(--danger)" stroke-width="2" stroke-dasharray="4 3"/>
      ${dotsAndLabels}
    </svg>
  `;
}

async function loadServiceHealthAndActions() {
  const [health, actions] = await Promise.all([
    api("/health"),
    api("/api/v1/permissions/actions"),
  ]);

  document.getElementById("service-title").textContent = health.service;
  document.getElementById("service-subtitle").textContent =
    `v${health.version} · ${health.environment}`;

  const actionSelect = document.getElementById("sim-action");
  const prevAction = actionSelect.value;
  actionSelect.innerHTML = actions
    .map((act) => `<option value="${escapeHtml(act)}">${escapeHtml(act)}</option>`)
    .join("");
  if (prevAction && actions.includes(prevAction)) {
    actionSelect.value = prevAction;
  }
}

async function loadPostureAndHardening() {
  const [monSummary, auditSummary, hardening, containers] = await Promise.all([
    api("/api/v1/monitoring/summary"),
    api("/api/v1/audit/summary"),
    api("/api/v1/emergency/hardening-status"),
    api("/api/v1/monitoring/containers"),
  ]);

  const totalViolations = auditSummary.policy_violations + auditSummary.security_incidents;
  document.getElementById("m-events").textContent = auditSummary.total_events;
  document.getElementById("m-ordinary-pill").textContent = `${auditSummary.ordinary_events} ordinary`;
  document.getElementById("m-violations").textContent = totalViolations;
  document.getElementById("m-incidents-pill").textContent = `${auditSummary.open_incidents} open incidents`;
  document.getElementById("m-alerts-pill").textContent = `${monSummary.open_alerts} open alerts`;
  document.getElementById("m-containers").textContent = containers.length;
  document.getElementById("m-runtime-pill").textContent = hardening.runtime_capabilities.recommended_runtime;
  document.getElementById("bell-count").textContent = monSummary.open_alerts;
  document.getElementById("nav-badge-incidents").textContent = auditSummary.open_incidents + monSummary.open_alerts;

  renderComplianceGauge(auditSummary);
  renderCategoryChart(monSummary);

  const pills = [
    pill(hardening.fail_closed ? "FAIL-CLOSED" : "FAIL-OPEN", hardening.fail_closed ? "ok" : "danger"),
    pill(hardening.monitoring_healthy ? "MONITOR UP" : "MONITOR DOWN", hardening.monitoring_healthy ? "ok" : "danger"),
    pill(
      hardening.audit_integrity.valid
        ? `CHAIN OK (${hardening.audit_integrity.checked_records})`
        : "CHAIN TAMPERED",
      hardening.audit_integrity.valid ? "ok" : "danger"
    ),
  ];
  document.getElementById("posture-pills").innerHTML = pills.join("");
  document.getElementById("sidebar-posture").innerHTML = pills.join("");

  const caps = hardening.runtime_capabilities;
  const prof = hardening.isolation_profile;
  document.getElementById("hardening-box").innerHTML = `
    <div class="item-card">
      <div class="item-top">
        <strong>Container Hardening Profile</strong>
        ${pill(`NET: ${prof.network_mode.toUpperCase()}`, prof.network_mode === "none" ? "ok" : "warn")}
      </div>
      <div class="mono">Image: ${escapeHtml(prof.image)} | UID: ${prof.user_id}:${prof.group_id}</div>
      <div class="muted">ReadOnly Root: ${prof.read_only_root} | CapDrop ALL: ${prof.drop_all_capabilities} | NoNewPrivs: ${prof.no_new_privileges}</div>
      <div class="muted">Limits: ${prof.limits.memory_mb}MB RAM, ${prof.limits.cpus} CPU, ${prof.limits.pids_limit} PIDs, ${prof.limits.timeout_seconds}s timeout</div>
    </div>
    <div class="item-card">
      <div class="item-top">
        <strong>Live Host Capabilities</strong>
        ${pill(caps.docker_daemon_reachable ? "Docker Daemon UP" : "Docker Daemon DOWN", caps.docker_daemon_reachable ? "ok" : "danger")}
      </div>
      <div class="muted">Agent Image Built: ${caps.agent_image_ready} | Seccomp Profile: ${caps.seccomp_profile_present}</div>
      <div class="muted">gVisor (runsc): ${caps.gvisor_runsc_available} | KVM (Firecracker): ${caps.kvm_available}</div>
      <div class="muted">${caps.notes.map(escapeHtml).join(" ")}</div>
    </div>
    <div class="item-card">
      <div class="item-top">
        <strong>Running Sandbox Containers</strong>
        ${pill(String(containers.length), containers.length ? "warn" : "ok")}
      </div>
      <div class="mono">${containers.length ? containers.map(escapeHtml).join(", ") : "None currently running"}</div>
    </div>
  `;
}

async function loadAgents() {
  const agents = await api("/api/v1/permissions/agents");
  const select = document.getElementById("sim-agent");
  const prev = select.value;
  select.innerHTML = agents
    .map((a) => `<option value="${escapeHtml(a.agent_id)}">${escapeHtml(a.name)} (${escapeHtml(a.agent_id)})</option>`)
    .join("");
  if (prev && agents.some((a) => a.agent_id === prev)) {
    select.value = prev;
  }

  document.getElementById("agents-list").innerHTML = agents.map((a) => `
    <div class="item-card">
      <div class="item-top">
        <strong>${escapeHtml(a.name)} <span class="muted">(${escapeHtml(a.agent_id)})</span></strong>
        ${pill(a.active ? "ACTIVE" : "SUSPENDED", a.active ? "ok" : "danger")}
      </div>
      <div class="muted">Role: ${escapeHtml(a.role)} | Workspace: <span class="mono">${escapeHtml(a.workspace_root)}</span></div>
      <div class="muted">Approved pkgs: ${a.approved_packages.length ? escapeHtml(a.approved_packages.join(", ")) : "none"} | Domains: ${a.allowed_domains.length ? escapeHtml(a.allowed_domains.join(", ")) : "none"}</div>
      <div class="btn-row" style="margin-top:0.5rem;margin-bottom:0;">
        ${a.active
          ? `<button class="btn btn-danger btn-sm" onclick="terminateAgent('${escapeHtml(a.agent_id)}')">Emergency Terminate</button>`
          : `<button class="btn btn-ok btn-sm" onclick="reactivateAgent('${escapeHtml(a.agent_id)}')">Reactivate (Password)</button>`}
      </div>
    </div>
  `).join("");

  await loadWorkspaceFiles();
}

async function loadWorkspaceFiles() {
  const agentId = document.getElementById("sim-agent").value;
  const box = document.getElementById("workspace-files");
  if (!agentId) {
    box.innerHTML = `<div class="muted">No agent selected.</div>`;
    return;
  }
  const files = await api(`/api/v1/sandbox/files?agent_id=${encodeURIComponent(agentId)}`);
  if (!files.length) {
    box.innerHTML = `<div class="muted">No files in ${escapeHtml(agentId)} workspace yet.</div>`;
    return;
  }
  box.innerHTML = files.map((f) => `
    <div class="item-card">
      <div class="item-top">
        <span class="mono">${escapeHtml(f.path)}</span>
        <span class="muted">${f.size_bytes} bytes</span>
      </div>
    </div>
  `).join("");
}

async function loadApprovals() {
  const items = await api("/api/v1/approvals");
  const pendingCount = items.filter((i) => i.status === "PENDING").length;
  document.getElementById("m-approvals").textContent = pendingCount;
  document.getElementById("nav-badge-approvals").textContent = pendingCount;

  const box = document.getElementById("approvals-list");
  if (!items.length) {
    box.innerHTML = `<div class="muted">No approval requests recorded.</div>`;
    return;
  }
  box.innerHTML = items.slice(0, 15).map((item) => `
    <div class="item-card">
      <div class="item-top">
        <span class="mono">${escapeHtml(item.approval_id)}</span>
        ${pill(item.status, decisionKind(item.status))}
      </div>
      <div><strong>${escapeHtml(item.agent_id)}</strong> → <span class="mono">${escapeHtml(item.action)}: ${escapeHtml(item.normalized_target)}</span></div>
      <div class="muted">${escapeHtml(item.reason)} | Attempts: ${item.attempts_used}/${item.max_attempts} | Expires: ${escapeHtml(item.expires_at)}</div>
      ${item.status === "PENDING" ? `
        <div class="btn-row" style="margin-top:0.45rem;margin-bottom:0;">
          <button class="btn btn-ok btn-sm" onclick="decideApproval('${escapeHtml(item.approval_id)}', true)">Approve</button>
          <button class="btn btn-danger btn-sm" onclick="decideApproval('${escapeHtml(item.approval_id)}', false)">Deny</button>
          <button class="btn btn-outline btn-sm" onclick="revokeApproval('${escapeHtml(item.approval_id)}')">Revoke</button>
        </div>` : ""}
    </div>
  `).join("");
}

async function loadAlertsAndIncidents() {
  const [alerts, incidents] = await Promise.all([
    api("/api/v1/monitoring/alerts?unresolved_only=true"),
    api("/api/v1/audit/incidents"),
  ]);

  const alertsEl = document.getElementById("alerts-list");
  alertsEl.innerHTML = alerts.length
    ? alerts.slice(0, 10).map((a) => `
      <div class="item-card">
        <div class="item-top">
          <strong>${escapeHtml(a.title)}</strong>
          ${pill(a.severity, "danger")}
        </div>
        <div class="mono">${escapeHtml(a.agent_id)}: ${escapeHtml(a.target)}</div>
        <div class="muted">${escapeHtml(a.description)}</div>
        <button class="btn btn-outline btn-sm" style="margin-top:0.4rem;" onclick="resolveAlert('${escapeHtml(a.alert_id)}')">Resolve Alert</button>
      </div>`).join("")
    : `<div class="muted">No unresolved alerts.</div>`;

  const incEl = document.getElementById("incidents-list");
  incEl.innerHTML = incidents.length
    ? incidents.slice(0, 10).map((inc) => `
      <div class="item-card">
        <div class="item-top">
          <span class="mono">${escapeHtml(inc.incident_id)}</span>
          ${pill(inc.status, inc.status === "RESOLVED" ? "ok" : "danger")}
        </div>
        <div><strong>${escapeHtml(inc.title)}</strong></div>
        <div class="mono">${escapeHtml(inc.agent_id)} → ${escapeHtml(inc.target)}</div>
        <div class="muted">${escapeHtml(inc.description)}</div>
        ${inc.status !== "RESOLVED" ? `
          <div class="btn-row" style="margin-top:0.4rem;margin-bottom:0;">
            <button class="btn btn-outline btn-sm" onclick="setIncidentStatus('${escapeHtml(inc.incident_id)}', 'CONTAINED')">Mark Contained</button>
            <button class="btn btn-ok btn-sm" onclick="setIncidentStatus('${escapeHtml(inc.incident_id)}', 'RESOLVED')">Resolve</button>
          </div>` : ""}
      </div>`).join("")
    : `<div class="muted">No escalated security incidents.</div>`;
}

function renderAuditEventsList() {
  const q = (document.getElementById("global-search").value || "").trim().toLowerCase();
  const filtered = q
    ? cachedAuditEvents.filter((ev) =>
        `${ev.agent_id} ${ev.action} ${ev.target} ${ev.decision} ${ev.reason}`.toLowerCase().includes(q)
      )
    : cachedAuditEvents;

  const box = document.getElementById("audit-list");
  box.innerHTML = filtered.length
    ? filtered.map((ev) => `
      <div class="item-card">
        <div class="item-top">
          <span class="mono">#${ev.seq ?? "?"} ${escapeHtml(ev.agent_id)} · ${escapeHtml(ev.action)}</span>
          ${pill(ev.classification, decisionKind(ev.classification))}
        </div>
        <div class="mono">${escapeHtml(ev.target)} → ${escapeHtml(ev.decision)} (${escapeHtml(ev.risk_level)})</div>
        <div class="muted">${escapeHtml(ev.reason)} · ${escapeHtml(ev.timestamp)}</div>
      </div>`).join("")
    : `<div class="muted">No audit records found.</div>`;
}

function renderPoliciesList() {
  const q = (document.getElementById("global-search").value || "").trim().toLowerCase();
  const filtered = q
    ? cachedPolicies.filter((r) =>
        `${r.rule_id} ${r.description} ${r.effect}`.toLowerCase().includes(q)
      )
    : cachedPolicies;

  document.getElementById("policy-table").innerHTML = filtered.map((r) => `
    <div class="item-card">
      <div class="item-top">
        <span class="mono">${escapeHtml(r.rule_id)}</span>
        ${pill(r.effect, decisionKind(r.effect))}
      </div>
      <div>${escapeHtml(r.description)}</div>
      <div class="muted">Priority: ${r.priority} | Risk: ${escapeHtml(r.risk_level)}</div>
    </div>
  `).join("");
}

function applyGlobalFilter() {
  renderAuditEventsList();
  renderPoliciesList();
}

async function loadAuditEvents() {
  const filter = document.getElementById("audit-filter").value;
  const query = filter ? `?classification=${encodeURIComponent(filter)}&limit=50` : "?limit=50";
  cachedAuditEvents = await api(`/api/v1/audit/events${query}`);
  renderAuditEventsList();
  renderTimelineChart(cachedAuditEvents);
}

async function loadPolicies() {
  cachedPolicies = await api("/api/v1/permissions/policy");
  renderPoliciesList();
}

async function evaluateAction() {
  const out = document.getElementById("sim-output");
  const target = document.getElementById("sim-target").value.trim();
  if (!target) {
    out.textContent = "Enter a target before evaluating.";
    return;
  }
  try {
    const res = await api("/api/v1/permissions/evaluate", {
      method: "POST",
      body: JSON.stringify({
        agent_id: document.getElementById("sim-agent").value,
        action: document.getElementById("sim-action").value,
        target,
      }),
    });
    out.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  }
  await refreshAll();
}

async function runInSandbox() {
  const out = document.getElementById("sim-output");
  const command = document.getElementById("sim-target").value.trim();
  if (!command) {
    out.textContent = "Enter a command to execute in the sandbox.";
    return;
  }
  const approvalId = document.getElementById("sim-approval-id").value.trim() || null;
  const approvalToken = document.getElementById("sim-approval-token").value.trim() || null;

  try {
    const res = await api("/api/v1/sandbox/execute", {
      method: "POST",
      body: JSON.stringify({
        agent_id: document.getElementById("sim-agent").value,
        command,
        approval_id: approvalId,
        approval_token: approvalToken,
      }),
    });
    out.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  }
  await refreshAll();
}

async function decideApproval(id, approve) {
  const password = document.getElementById("owner-password").value;
  if (!password) {
    alert("Enter the host operator password first.");
    return;
  }
  try {
    const res = await api(`/api/v1/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ approve, password, note: "Decided from Control Room UI" }),
    });
    if (res.approval_token) {
      document.getElementById("sim-approval-id").value = id;
      document.getElementById("sim-approval-token").value = res.approval_token;
      document.getElementById("sim-output").textContent =
        `APPROVED (${id})\nOne-time scoped token (also filled into runner):\n${res.approval_token}`;
    }
  } catch (err) {
    alert(err.message);
  }
  await refreshAll();
}

async function revokeApproval(id) {
  await api(`/api/v1/approvals/${id}/revoke`, { method: "POST" });
  await refreshAll();
}

async function terminateAgent(agentId) {
  await api(`/api/v1/emergency/agents/${agentId}/terminate`, {
    method: "POST",
    body: JSON.stringify({ reason: "Terminated via Control Room kill switch" }),
  });
  await refreshAll();
}

async function reactivateAgent(agentId) {
  const password = document.getElementById("owner-password").value;
  if (!password) {
    alert("Enter the host operator password to reactivate.");
    return;
  }
  try {
    await api(`/api/v1/emergency/agents/${agentId}/reactivate`, {
      method: "POST",
      body: JSON.stringify({ password, reason: "Reactivated via Control Room" }),
    });
  } catch (err) {
    alert(err.message);
  }
  await refreshAll();
}

async function resolveAlert(alertId) {
  await api(`/api/v1/monitoring/alerts/${alertId}/resolve`, { method: "POST" });
  await refreshAll();
}

async function setIncidentStatus(incidentId, status) {
  await api(`/api/v1/audit/incidents/${incidentId}/status`, {
    method: "POST",
    body: JSON.stringify({ status, notes: `Updated to ${status} in dashboard` }),
  });
  await refreshAll();
}

async function verifyIntegrity() {
  const res = await api("/api/v1/audit/integrity");
  document.getElementById("sim-output").textContent = JSON.stringify(res, null, 2);
  await loadPostureAndHardening();
}

async function refreshAll() {
  await Promise.all([
    loadServiceHealthAndActions(),
    loadPostureAndHardening(),
    loadAgents(),
    loadApprovals(),
    loadAlertsAndIncidents(),
    loadAuditEvents(),
    loadPolicies(),
  ]);
  document.getElementById("last-sync").textContent = `Updated ${new Date().toLocaleTimeString()}`;
}

refreshAll();
setInterval(refreshAll, 5000);
