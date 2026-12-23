(() => {
  const state = {
    view: "dashboard",
    serviceFilter: "",
    incidentFilter: "open",
    activeTab: "alerts",
    selectedIncidentId: null,
    logLevel: "",
    token: "",
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleTimeString();
  }

  function fmtDateTime(iso) {
    if (!iso) return "never";
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString();
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3400);
  }

  async function api(url, opts = {}) {
    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
    const res = await fetch(url, { credentials: "same-origin", ...opts, headers });
    if (res.status === 401) {
      $("loginModal").classList.remove("hidden");
      throw new Error("Authentication required");
    }
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`${res.status}: ${txt}`);
    }
    return res.json();
  }

  function renderLatencyChart(series) {
    const el = $("latencyChart");
    if (!series.length) {
      el.innerHTML = `<div class="empty">Waiting for metrics…</div>`;
      return;
    }
    const w = 620, h = 200, padL = 46, padR = 24, padT = 12, padB = 26;
    const cw = w - padL - padR;
    const ch = h - padT - padB;
    const maxVal = Math.max(200, ...series.map((p) => p.p99_ms || 0)) * 1.15;

    const x = (i) => padL + (i / Math.max(1, series.length - 1)) * cw;
    const y = (v) => padT + ch - (v / maxVal) * ch;
    const path = (key) =>
      series.map((p, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(p[key] || 0).toFixed(1)}`).join(" ");

    const grid = [0, 0.25, 0.5, 0.75, 1]
      .map((t) => {
        const val = maxVal * t;
        const py = y(val).toFixed(1);
        return `
          <line x1="${padL}" y1="${py}" x2="${w - padR}" y2="${py}" stroke="#243047" stroke-dasharray="3,3" />
          <text x="${padL - 6}" y="${Number(py) + 4}" fill="#8b9bb4" font-size="10" text-anchor="end">${Math.round(val)}</text>
        `;
      })
      .join("");

    const labels = [0, Math.floor(series.length / 2), series.length - 1]
      .filter((v, idx, arr) => arr.indexOf(v) === idx)
      .map((i, idx, arr) => {
        const anchor = idx === 0 ? "start" : idx === arr.length - 1 ? "end" : "middle";
        return `<text x="${x(i).toFixed(1)}" y="${h - 6}" fill="#8b9bb4" font-size="10" text-anchor="${anchor}">${esc(series[i].bucket)}</text>`;
      })
      .join("");

    el.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
        ${grid}
        <path d="${path("p99_ms")}" fill="none" stroke="#ef4444" stroke-width="2" />
        <path d="${path("p95_ms")}" fill="none" stroke="#f59e0b" stroke-width="2.2" />
        <path d="${path("p50_ms")}" fill="none" stroke="#38bdf8" stroke-width="2" />
        ${labels}
      </svg>
    `;
  }

  function renderTrafficChart(series) {
    const el = $("trafficChart");
    if (!series.length) {
      el.innerHTML = `<div class="empty">Waiting for traffic…</div>`;
      return;
    }
    const w = 620, h = 200, padL = 38, padR = 24, padT = 12, padB = 26;
    const cw = w - padL - padR;
    const ch = h - padT - padB;
    const maxReq = Math.max(5, ...series.map((p) => p.requests || 0)) * 1.15;
    const bw = Math.max(4, cw / series.length - 4);

    const grid = [0, 0.5, 1]
      .map((t) => {
        const val = maxReq * t;
        const py = padT + ch - t * ch;
        return `
          <line x1="${padL}" y1="${py.toFixed(1)}" x2="${w - padR}" y2="${py.toFixed(1)}" stroke="#243047" stroke-dasharray="3,3" />
          <text x="${padL - 6}" y="${(py + 4).toFixed(1)}" fill="#8b9bb4" font-size="10" text-anchor="end">${Math.round(val)}</text>
        `;
      })
      .join("");

    const bars = series
      .map((p, i) => {
        const bx = padL + (i / series.length) * cw + 2;
        const rh = (p.requests / maxReq) * ch;
        const eh = (p.errors / maxReq) * ch;
        return `
          <rect x="${bx.toFixed(1)}" y="${(padT + ch - rh).toFixed(1)}" width="${bw.toFixed(1)}" height="${rh.toFixed(1)}" rx="2" fill="rgba(59,130,246,0.55)" />
          ${eh > 0 ? `<rect x="${bx.toFixed(1)}" y="${(padT + ch - eh).toFixed(1)}" width="${bw.toFixed(1)}" height="${eh.toFixed(1)}" rx="2" fill="#ef4444" />` : ""}
        `;
      })
      .join("");

    const labels = [0, Math.floor(series.length / 2), series.length - 1]
      .filter((v, idx, arr) => arr.indexOf(v) === idx)
      .map((i, idx, arr) => {
        const bx = padL + (i / series.length) * cw + bw / 2;
        const anchor = idx === 0 ? "start" : idx === arr.length - 1 ? "end" : "middle";
        return `<text x="${bx.toFixed(1)}" y="${h - 6}" fill="#8b9bb4" font-size="10" text-anchor="${anchor}">${esc(series[i].bucket)}</text>`;
      })
      .join("");

    el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${grid}${bars}${labels}</svg>`;
  }

  function renderOverview(data) {
    $("kpiRps").textContent = data.requests_per_sec.toFixed(2);
    $("kpiEvents").textContent = `${data.total_events} events (${data.window_minutes}m)`;
    $("kpiErrorRate").textContent = `${data.error_rate.toFixed(1)}%`;
    $("kpiErrorRate").style.color = data.error_rate >= 10 ? "#f87171" : data.error_rate >= 4 ? "#fbbf24" : "#86efac";
    $("kpiErrors").textContent = `${data.total_error_events} error events`;
    $("kpiP95").textContent = `${data.p95_ms.toFixed(0)} ms`;
    $("kpiP95").style.color = data.p95_ms >= 650 ? "#f87171" : data.p95_ms >= 350 ? "#fbbf24" : "#e6ecf5";
    $("kpiLatSplit").textContent = `p50: ${data.p50_ms.toFixed(0)} · p99: ${data.p99_ms.toFixed(0)} ms`;
    $("kpiOpenInc").textContent = data.open_incidents;
    $("kpiTotalInc").textContent = `${data.total_incidents} total clustered`;
    $("kpiNoise").textContent = `${data.noise_reduction_pct.toFixed(1)}%`;
    $("kpiServices").textContent = data.services_count;
    $("kpiAnomaliesSub").textContent = `${data.anomalies_recent} anomalies (15m)`;
    $("navSvcCount").textContent = data.services_count;
    $("queueBadge").textContent = `Queue: ${data.queue_backend} (${data.queue_depth}) · processed ${data.processed_total}`;

    const outageEl = $("outageStatusText");
    if (data.active_outages && data.active_outages.length) {
      const desc = data.active_outages
        .map((o) => `${o.service}: ${o.outage_type} (${o.remaining_seconds}s left)`)
        .join(" | ");
      outageEl.innerHTML = `<span style="color:#fca5a5;font-weight:600">ACTIVE OUTAGE → ${esc(desc)}</span>`;
    } else {
      outageEl.textContent = "All services nominal — click a button to inject a live outage.";
    }
  }

  function renderIncidents(items) {
    const el = $("incidentsList");
    if (!items.length) {
      el.innerHTML = `<div class="empty">No ${state.incidentFilter === "open" ? "open " : ""}incidents right now.</div>`;
      return;
    }
    const existing = new Map();
    el.querySelectorAll(".incident-card[data-id]").forEach((node) => {
      existing.set(node.dataset.id, node);
    });
    const emptyNode = el.querySelector(".empty");
    if (emptyNode) emptyNode.remove();

    const activeIds = new Set();
    items.forEach((inc) => {
      const idStr = String(inc.id);
      activeIds.add(idStr);
      const sevClass = `sev-${inc.severity}`;
      const statusClass = inc.status === "resolved" ? "status-resolved" : "";
      const badgeClass =
        inc.status === "resolved"
          ? "badge-ok"
          : inc.severity === "critical"
          ? "badge-critical"
          : inc.severity === "high"
          ? "badge-high"
          : "badge-medium";
      const html = `
        <div class="inc-top">
          <span class="inc-title">#${inc.id} ${esc(inc.title)}</span>
          <span class="badge ${badgeClass}">${esc(inc.status === "resolved" ? "resolved" : inc.severity)}</span>
        </div>
        <div class="inc-sub">
          <span class="badge badge-count">${inc.occurrence_count}x events</span>
          <span>service: ${esc(inc.service)}</span>
          <span>kind: ${esc(inc.kind)}</span>
          <span>last: ${fmtTime(inc.last_seen)}</span>
        </div>
        ${inc.rca_summary ? `<div class="inc-rca">${esc(inc.rca_summary.slice(0, 185))}${inc.rca_summary.length > 185 ? "…" : ""}</div>` : ""}
      `;
      let card = existing.get(idStr);
      if (!card) {
        card = document.createElement("div");
        card.dataset.id = idStr;
        card.setAttribute("role", "button");
        card.tabIndex = 0;
      }
      card.className = `incident-card ${sevClass} ${statusClass}`;
      if (card.dataset.sig !== html) {
        card.innerHTML = html;
        card.dataset.sig = html;
      }
      el.appendChild(card);
    });
    existing.forEach((node, id) => {
      if (!activeIds.has(id)) node.remove();
    });
  }

  function renderServices(items) {
    const sel = $("serviceFilter");
    const curVal = state.serviceFilter;
    const names = items.map((s) => s.name);
    const sig = names.join("|");
    if (sel.dataset.sig !== sig) {
      sel.innerHTML =
        `<option value="">All Services (${names.length})</option>` +
        names.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("");
      sel.value = names.includes(curVal) ? curVal : "";
      sel.dataset.sig = sig;
    }

    const tbody = $("servicesTableBody");
    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="10" class="empty">No services registered yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = items
      .map((s) => {
        const badge =
          s.status === "online" ? "badge-ok" : s.status === "degraded" ? "badge-critical" : "badge-medium";
        return `
          <tr>
            <td><strong>${esc(s.name)}</strong> ${s.auto_registered ? `<span class="badge badge-count">auto</span>` : ""}</td>
            <td>${esc(s.app_name || "-")} / ${esc(s.environment)}</td>
            <td><span class="badge ${badge}">${esc(s.status)}</span></td>
            <td>${esc(s.version)} ${s.sdk_version ? `<span class="muted">sdk ${esc(s.sdk_version)}</span>` : ""}</td>
            <td>${s.event_count}</td>
            <td style="color:${s.error_rate >= 10 ? "#fca5a5" : s.error_rate >= 3 ? "#fcd34d" : "#86efac"}">${s.error_rate.toFixed(1)}%</td>
            <td>${s.avg_latency_ms.toFixed(0)}ms</td>
            <td>${s.open_incidents}</td>
            <td>${fmtTime(s.last_seen)}</td>
            <td><button class="btn btn-xs btn-ghost" data-filter-svc="${esc(s.name)}">Inspect</button></td>
          </tr>
        `;
      })
      .join("");
    tbody.querySelectorAll("[data-filter-svc]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.serviceFilter = btn.dataset.filterSvc;
        $("serviceFilter").value = state.serviceFilter;
        switchView("dashboard");
      });
    });
  }

  function renderAnomalies(items) {
    const el = $("anomaliesList");
    if (!items.length) {
      el.innerHTML = `<div class="empty">No anomalies detected yet.</div>`;
      return;
    }
    el.innerHTML = items
      .slice(0, 6)
      .map(
        (a) => `
        <div class="item-card">
          <div class="head">
            <span>${esc(a.service)} · ${esc(a.detector)}</span>
            <span class="badge badge-${a.severity === "critical" ? "critical" : a.severity === "high" ? "high" : "medium"}">${esc(a.severity)}</span>
          </div>
          <div>${esc(a.summary)}</div>
          <div class="muted small">${fmtTime(a.detected_at)} · score=${a.score}</div>
        </div>
      `
      )
      .join("");
  }

  function renderAlerts(items) {
    const el = $("alertsList");
    if (!items.length) {
      el.innerHTML = `<div class="empty">No alerts dispatched yet.</div>`;
      return;
    }
    el.innerHTML = items
      .slice(0, 8)
      .map(
        (a) => `
        <div class="item-card">
          <div class="head">
            <span>${esc(a.title)}</span>
            <span class="badge badge-count">${esc(a.channel)}:${esc(a.delivery_status)}</span>
          </div>
          <div class="muted small">${esc(a.message.slice(0, 150))}</div>
          <div class="muted small">${fmtTime(a.created_at)}</div>
        </div>
      `
      )
      .join("");
  }

  function renderEndpoints(items) {
    $("endpointsBody").innerHTML = items
      .map(
        (ep) => `
        <tr>
          <td>${esc(ep.service)}</td>
          <td>${esc(ep.method)} ${esc(ep.endpoint)}</td>
          <td>${ep.requests}</td>
          <td style="color:${ep.error_rate >= 10 ? "#fca5a5" : ep.error_rate >= 3 ? "#fcd34d" : "#86efac"}">${ep.error_rate.toFixed(1)}%</td>
          <td>${ep.p95_ms.toFixed(0)}ms</td>
        </tr>
      `
      )
      .join("");
  }

  function renderLogs(items) {
    const el = $("logsList");
    if (!items.length) {
      el.innerHTML = `<div class="empty">No logs matching filter.</div>`;
      return;
    }
    el.innerHTML = items
      .map(
        (l) => `
        <div class="log-row lvl-${esc(l.level)}">
          <span>${fmtTime(l.timestamp)}</span>
          <strong>[${esc(l.level)}]</strong>
          <span>${esc(l.service)}</span>
          <span>${l.status_code}</span>
          <span>${l.latency_ms.toFixed(0)}ms</span>
          — ${esc(l.message)}
        </div>
      `
      )
      .join("");
  }

  async function loadKeys() {
    try {
      const keys = await api("/api/v1/keys");
      const tbody = $("keysTableBody");
      if (!keys.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty">No API keys created yet.</td></tr>`;
        return;
      }
      tbody.innerHTML = keys
        .map(
          (k) => `
          <tr>
            <td><strong>${esc(k.name)}</strong><br/><span class="muted small">${esc(k.app_name)}</span></td>
            <td><code>${esc(k.key_prefix)}</code></td>
            <td>${esc(k.scopes.join(", "))}</td>
            <td>${k.requests_count}</td>
            <td><span class="badge ${k.is_active ? "badge-ok" : "badge-critical"}">${k.is_active ? "active" : "revoked"}</span></td>
            <td>
              ${k.is_active ? `<button class="btn btn-xs btn-warn" data-rotate="${k.id}">Rotate</button> <button class="btn btn-xs btn-danger" data-revoke="${k.id}">Revoke</button>` : `<span class="muted small">—</span>`}
            </td>
          </tr>
        `
        )
        .join("");

      tbody.querySelectorAll("[data-revoke]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await api(`/api/v1/keys/${btn.dataset.revoke}`, { method: "DELETE" });
          showToast("API key revoked.");
          loadKeys();
        });
      });
      tbody.querySelectorAll("[data-rotate]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const res = await api(`/api/v1/keys/${btn.dataset.rotate}/rotate`, { method: "POST" });
          $("newKeyValue").textContent = res.api_key;
          $("newKeyBanner").classList.remove("hidden");
          showToast("API key rotated — copy the new key!");
          loadKeys();
        });
      });
    } catch (err) {
      $("keysTableBody").innerHTML = `<tr><td colspan="6" class="empty">${esc(err.message)}</td></tr>`;
    }
  }

  async function loadAdmin() {
    try {
      const [auth, ret, hooks, audit] = await Promise.all([
        api("/api/v1/auth/status"),
        api("/api/v1/admin/retention"),
        api("/api/v1/admin/webhooks"),
        api("/api/v1/admin/audit?limit=25"),
      ]);
      $("authBadge").textContent = auth.auth_enabled ? `Auth: ${auth.username} (${auth.role})` : "Auth: Demo";
      $("securityPosture").textContent =
        `AUTH_ENABLED=${auth.auth_enabled} · INGEST_KEY_REQUIRED=${auth.require_ingest_api_key} · HTTPS_WEBHOOKS=${auth.webhook_require_https}`;

      $("retDays").value = ret.retention_days;
      $("retMaxEvents").value = ret.max_events;
      $("retInterval").value = ret.cleanup_interval_minutes;
      $("retIncDays").value = ret.prune_resolved_incidents_days;
      $("retentionStats").textContent =
        `Stored logs: ${ret.stored_events} · Oldest: ${fmtDateTime(ret.oldest_event_at)} · Last pruned: ${fmtDateTime(ret.last_pruned_at)} (${ret.last_pruned_deleted} deleted)`;

      const whEl = $("webhooksList");
      whEl.innerHTML = hooks.length
        ? hooks
            .map(
              (w) => `
              <div class="item-card">
                <div class="head">
                  <span>${esc(w.name)} (${esc(w.channel)})</span>
                  <span class="badge ${w.has_secret ? "badge-ok" : "badge-medium"}">${w.has_secret ? "HMAC signed" : "unsigned"}</span>
                </div>
                <div class="muted small">${esc(w.url)} · min=${esc(w.min_severity)}</div>
              </div>
            `
            )
            .join("")
        : `<div class="empty">No webhooks configured yet.</div>`;

      $("auditTableBody").innerHTML = audit.length
        ? audit
            .map(
              (a) => `
              <tr>
                <td>${fmtTime(a.created_at)}</td>
                <td>${esc(a.actor)}</td>
                <td><code>${esc(a.action)}</code></td>
                <td>${esc(a.resource)}</td>
                <td class="muted">${esc(a.detail)}</td>
              </tr>
            `
            )
            .join("")
        : `<tr><td colspan="5" class="empty">No audit events recorded yet.</td></tr>`;
    } catch (err) {
      console.error("Admin load failed:", err);
    }
  }

  async function openIncidentDrawer(id) {
    state.selectedIncidentId = id;
    const drawer = $("rcaDrawer");
    drawer.classList.remove("hidden");
    drawer.setAttribute("aria-hidden", "false");
    $("drawerBody").scrollTop = 0;
    $("drawerBody").innerHTML = `<div class="empty">Loading grounded RCA evidence…</div>`;
    try {
      const [inc, rca] = await Promise.all([
        api(`/api/v1/incidents/${id}`),
        api(`/api/v1/incidents/${id}/rca`),
      ]);
      $("drawerMeta").textContent = `Incident #${inc.id} · ${inc.service} · ${inc.occurrence_count} clustered events · source: ${rca.source} · confidence: ${Math.round(rca.confidence * 100)}%`;
      $("drawerTitle").textContent = inc.title;
      $("ackBtn").disabled = inc.status === "acknowledged" || inc.status === "resolved";
      $("resolveBtn").disabled = inc.status === "resolved";

      const citationsHtml = (rca.citations || [])
        .map(
          (c) => `
          <div class="citation-card">
            <strong>[log#${c.log_id}]</strong> ${esc(c.service)} ${esc(c.endpoint)} · HTTP ${c.status_code} · ${c.latency_ms}ms<br/>
            <span class="muted">${esc(c.excerpt)}</span>
          </div>
        `
        )
        .join("");

      const actionsHtml = (rca.recommended_actions || []).map((a) => `<li>${esc(a)}</li>`).join("");

      $("drawerBody").innerHTML = `
        <div class="rca-box"><h3>Grounded Summary</h3><p style="font-size:13.5px">${esc(rca.summary)}</p></div>
        <div class="rca-box"><h3>Root-Cause Hypothesis</h3><p style="font-size:13.5px">${esc(rca.root_cause_hypothesis)}</p></div>
        <div class="rca-box"><h3>Recommended Mitigation</h3><ul>${actionsHtml}</ul></div>
        <div class="rca-box"><h3>Cited Log Evidence (${(rca.citations || []).length})</h3>${citationsHtml || `<div class="muted small">No log citations attached.</div>`}</div>
        ${inc.sample_stack_trace ? `<div class="rca-box"><h3>Normalized Stack Trace Sample</h3><pre class="stack">${esc(inc.sample_stack_trace)}</pre></div>` : ""}
        <div class="muted small">Fingerprint: <code>${esc(inc.fingerprint)}</code> · Signature: <code>${esc(inc.normalized_signature)}</code></div>
      `;
    } catch (err) {
      $("drawerBody").innerHTML = `<div class="empty">Failed to load incident: ${esc(err.message)}</div>`;
    }
  }

  function closeDrawer() {
    const drawer = $("rcaDrawer");
    drawer.classList.add("hidden");
    drawer.setAttribute("aria-hidden", "true");
    state.selectedIncidentId = null;
  }

  function switchView(view) {
    state.view = view;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    document.querySelectorAll(".view-pane").forEach((p) => p.classList.toggle("active", p.id === `view-${view}`));
    if (view === "keys") loadKeys();
    if (view === "admin") loadAdmin();
    refreshAll();
  }

  async function refreshAll() {
    try {
      const svcQ = state.serviceFilter ? `&service=${encodeURIComponent(state.serviceFilter)}` : "";
      const incUrl = `/api/v1/incidents?limit=40${state.incidentFilter === "open" ? "&status=open" : ""}${svcQ}`;
      const logUrl = `/api/v1/logs?limit=45${state.logLevel ? `&level=${state.logLevel}` : ""}${svcQ}`;

      const [overview, services, series, incidents, anomalies, alerts, endpoints, logs] = await Promise.all([
        api(`/api/v1/overview?window_minutes=15${svcQ}`),
        api("/api/v1/services"),
        api(`/api/v1/timeseries?window_minutes=8&buckets=24${svcQ}`),
        api(incUrl),
        api(`/api/v1/anomalies?limit=15${svcQ}`),
        api("/api/v1/alerts?limit=15"),
        api(`/api/v1/endpoints?window_minutes=15&limit=12${svcQ}`),
        api(logUrl),
      ]);

      renderOverview(overview);
      renderServices(services);
      renderLatencyChart(series);
      renderTrafficChart(series);
      renderIncidents(incidents);
      renderAnomalies(anomalies);
      renderAlerts(alerts);
      renderEndpoints(endpoints);
      renderLogs(logs);
      $("liveBadge").textContent = "● LIVE";
    } catch (err) {
      $("liveBadge").textContent = "● RECONNECTING";
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    $("serviceFilter").addEventListener("change", (e) => {
      state.serviceFilter = e.target.value;
      refreshAll();
    });

    document.querySelectorAll("[data-outage]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const type = btn.dataset.outage;
        const body = { outage_type: type, duration_seconds: 60 };
        if (state.serviceFilter) body.service = state.serviceFilter;
        try {
          const res = await api("/api/v1/simulator/outage", { method: "POST", body: JSON.stringify(body) });
          showToast(`Injected ${type} on ${res.service} for ${res.duration_seconds}s`);
          setTimeout(refreshAll, 800);
        } catch (err) {
          showToast(`Failed: ${err.message}`);
        }
      });
    });

    $("burstBtn").addEventListener("click", async () => {
      await api("/api/v1/simulator/burst", {
        method: "POST",
        body: JSON.stringify({ count: 60, outage_type: "spike_500", service: state.serviceFilter || null }),
      });
      showToast("Enqueued 60x error burst — watch clustering collapse duplicates!");
      setTimeout(refreshAll, 900);
    });

    $("clearOutagesBtn").addEventListener("click", async () => {
      await api("/api/v1/simulator/clear", { method: "POST" });
      showToast("Cleared active outages. Traffic returning to baseline.");
      refreshAll();
    });

    $("testAlertBtn").addEventListener("click", async () => {
      await api("/api/v1/alerts/test", { method: "POST" });
      showToast("Dispatched test alert.");
      refreshAll();
    });

    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.incidentFilter = btn.dataset.incFilter;
        refreshAll();
      });
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        $(`tab-${btn.dataset.tab}`).classList.add("active");
      });
    });

    $("logLevelFilter").addEventListener("change", (e) => {
      state.logLevel = e.target.value;
      refreshAll();
    });

    $("drawerClose").addEventListener("click", closeDrawer);
    $("drawerBackdrop").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.selectedIncidentId !== null) closeDrawer();
    });
    $("incidentsList").addEventListener("click", (e) => {
      const card = e.target.closest(".incident-card[data-id]");
      if (card) openIncidentDrawer(Number(card.dataset.id));
    });
    $("incidentsList").addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        const card = e.target.closest(".incident-card[data-id]");
        if (card) {
          e.preventDefault();
          openIncidentDrawer(Number(card.dataset.id));
        }
      }
    });

    $("ackBtn").addEventListener("click", async () => {
      if (!state.selectedIncidentId) return;
      await api(`/api/v1/incidents/${state.selectedIncidentId}/ack`, { method: "POST" });
      showToast(`Incident #${state.selectedIncidentId} acknowledged.`);
      openIncidentDrawer(state.selectedIncidentId);
      refreshAll();
    });

    $("resolveBtn").addEventListener("click", async () => {
      if (!state.selectedIncidentId) return;
      await api(`/api/v1/incidents/${state.selectedIncidentId}/resolve`, { method: "POST" });
      showToast(`Incident #${state.selectedIncidentId} marked resolved.`);
      closeDrawer();
      refreshAll();
    });

    $("createKeyForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const svcs = $("keyServices").value
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const payload = {
        name: $("keyName").value.trim(),
        app_name: $("keyApp").value.trim(),
        scopes: $("keyScope").value.split(","),
        allowed_services: svcs,
      };
      const res = await api("/api/v1/keys", { method: "POST", body: JSON.stringify(payload) });
      $("newKeyValue").textContent = res.api_key;
      $("newKeyBanner").classList.remove("hidden");
      $("createKeyForm").reset();
      showToast(`Created API key '${res.name}'.`);
      loadKeys();
    });

    $("copyKeyBtn").addEventListener("click", () => {
      navigator.clipboard.writeText($("newKeyValue").textContent);
      showToast("API key copied to clipboard.");
    });

    $("retentionForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      await api("/api/v1/admin/retention", {
        method: "PUT",
        body: JSON.stringify({
          retention_days: Number($("retDays").value),
          max_events: Number($("retMaxEvents").value),
          cleanup_interval_minutes: Number($("retInterval").value),
          prune_resolved_incidents_days: Number($("retIncDays").value),
        }),
      });
      showToast("Data retention policy updated.");
      loadAdmin();
    });

    $("pruneNowBtn").addEventListener("click", async () => {
      const res = await api("/api/v1/admin/retention/prune", { method: "POST" });
      showToast(`Pruned ${res.total_deleted} expired records (${res.remaining_logs} logs left).`);
      loadAdmin();
      refreshAll();
    });

    $("webhookForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("webhookError").textContent = "";
      try {
        await api("/api/v1/admin/webhooks", {
          method: "POST",
          body: JSON.stringify({
            name: $("whName").value.trim(),
            channel: $("whChannel").value,
            url: $("whUrl").value.trim(),
            signing_secret: $("whSecret").value,
            min_severity: $("whSeverity").value,
            is_active: true,
          }),
        });
        showToast("Secure webhook saved.");
        $("whSecret").value = "";
        loadAdmin();
      } catch (err) {
        const msg = err.message;
        $("webhookError").textContent = `Webhook rejected: ${msg}`;
        showToast(`Webhook rejected: ${msg}`);
      }
    });

    $("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("loginError").textContent = "";
      try {
        const res = await fetch("/api/v1/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({
            username: $("loginUser").value.trim(),
            password: $("loginPass").value,
          }),
        });
        if (!res.ok) throw new Error("Invalid username or password");
        const data = await res.json();
        state.token = data.access_token;
        $("loginModal").classList.add("hidden");
        showToast(`Signed in as ${data.username} (${data.role}).`);
        refreshAll();
      } catch (err) {
        $("loginError").textContent = err.message;
      }
    });
  }

  bindEvents();
  refreshAll();
  api("/api/v1/auth/status")
    .then((auth) => {
      $("authBadge").textContent = auth.auth_enabled ? `Auth: ${auth.username || "locked"} (${auth.role})` : "Auth: Demo";
    })
    .catch(() => {});
  setInterval(refreshAll, 2500);
})();
