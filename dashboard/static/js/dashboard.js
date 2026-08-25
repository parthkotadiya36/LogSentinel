/**
 * LogSentinel Security Dashboard Frontend JavaScript
 * Single-Page Application (SPA) view switching, REST API fetching, dynamic DOM rendering,
 * threat scans, alert inspection, and XSS-safe text escaping.
 */

let activeAlertsCache = [];
let currentView = "dashboard";
let activeRunId = null;

document.addEventListener("DOMContentLoaded", () => {
  setupNavigationHandlers();
  setupSourceTabHandlers();
  setupGlobalActionHandlers();
  setupModalHandlers();
  setupPeriodicRefresh();
  initAlertsPageListeners();
  initEventsPageListeners();

  // Initial View Determination based on URL Hash or Pathname
  const initialView = getInitialView();
  switchView(initialView, false);
});

// ===================================================
// Log Source Input Mode Tab Switcher
// ===================================================

function setupSourceTabHandlers() {
  const tabs = document.querySelectorAll(".source-mode-tabs .tab-mode-btn");
  tabs.forEach(tab => {
    tab.addEventListener("click", () => {
      tabs.forEach(t => t.classList.remove("active"));
      tab.classList.add("active");

      const mode = tab.getAttribute("data-mode");
      const panels = ["sample", "public", "upload"];
      panels.forEach(p => {
        const panelEl = document.getElementById(`panel-mode-${p}`);
        if (panelEl) {
          panelEl.style.display = (p === mode) ? "block" : "none";
          if (p === mode) panelEl.classList.add("active");
          else panelEl.classList.remove("active");
        }
      });
    });
  });
}

// ===================================================
// Single-Page View Navigation Logic
// ===================================================

function getInitialView() {
  const hash = window.location.hash.replace("#", "").toLowerCase();
  if (["dashboard", "alerts", "events"].includes(hash)) {
    return hash;
  }

  const path = window.location.pathname.toLowerCase();
  if (path.includes("/alerts")) return "alerts";
  if (path.includes("/events")) return "events";

  return "dashboard";
}

function setupNavigationHandlers() {
  const navItems = document.querySelectorAll(".sidebar-nav a[data-view]");
  navItems.forEach(item => {
    item.addEventListener("click", (e) => {
      e.preventDefault();
      const targetView = item.getAttribute("data-view");
      switchView(targetView, true);
    });
  });

  window.addEventListener("hashchange", () => {
    const hashView = getInitialView();
    if (hashView !== currentView) {
      switchView(hashView, false);
    }
  });
}

function switchView(viewName, updateHash = true) {
  const validViews = ["dashboard", "alerts", "events"];
  if (!validViews.includes(viewName)) {
    viewName = "dashboard";
  }

  currentView = viewName;

  // 1. Hide all view sections, show target section
  validViews.forEach(v => {
    const sec = document.getElementById(`view-${v}`);
    if (sec) {
      sec.style.display = (v === viewName) ? "block" : "none";
    }
  });

  // 2. Update Sidebar Active Navigation Styling
  document.querySelectorAll(".sidebar-nav .nav-item").forEach(el => el.classList.remove("active"));
  const activeNav = document.getElementById(`nav-${viewName}`);
  if (activeNav) activeNav.classList.add("active");

  // 3. Update Breadcrumb Title
  const breadcrumb = document.getElementById("breadcrumb-current-text");
  if (breadcrumb) {
    breadcrumb.textContent = viewName === "alerts" ? "Alerts Log" : viewName === "events" ? "Raw Events" : "Dashboard";
  }

  // 4. Update URL Hash without page reload
  if (updateHash) {
    if (window.history && window.history.pushState) {
      window.history.pushState(null, "", `#${viewName}`);
    } else {
      window.location.hash = `#${viewName}`;
    }
  }

  // 5. Load Data for Active View
  if (viewName === "dashboard") {
    loadDashboardStats();
  } else if (viewName === "alerts") {
    loadAlertsList();
  } else if (viewName === "events") {
    loadEventsList();
  }
}

// ===================================================
// Global Actions (Scan, Reset, Upload, Public Dataset)
// ===================================================

function setupGlobalActionHandlers() {
  const btnRunScan = document.getElementById("btn-run-scan");
  const btnRunPublic = document.getElementById("btn-run-public-scan");
  const uploadForm = document.getElementById("upload-log-form");
  const btnReset = document.getElementById("btn-reset-db");
  const sampleSelector = document.getElementById("sample-attack-select");
  const publicSelector = document.getElementById("public-dataset-select");

  if (btnRunScan) {
    btnRunScan.addEventListener("click", () => {
      const selectedSample = sampleSelector ? sampleSelector.value : null;
      triggerScan("SAMPLE_LOG", selectedSample);
    });
  }

  if (btnRunPublic) {
    btnRunPublic.addEventListener("click", () => {
      const selectedDataset = publicSelector ? publicSelector.value : "Linux_2k.log";
      triggerScan("PUBLIC_DATASET", null, selectedDataset);
    });
  }

  if (uploadForm) {
    uploadForm.addEventListener("submit", (e) => {
      e.preventDefault();
      uploadAndAnalyzeLog();
    });
  }

  if (btnReset) {
    btnReset.addEventListener("click", () => {
      if (confirm("Are you sure you want to clear all security events and alerts from the database?")) {
        resetDatabase();
      }
    });
  }
}

function setupModalHandlers() {
  const modal = document.getElementById("modal-alert-detail");
  const closeBtn = document.getElementById("modal-close-btn");

  if (closeBtn && modal) {
    closeBtn.addEventListener("click", () => {
      modal.style.display = "none";
    });

    window.addEventListener("click", (e) => {
      if (e.target === modal) {
        modal.style.display = "none";
      }
    });
  }
}

function setupPeriodicRefresh() {
  // Refresh current view telemetry every 15 seconds if active
  setInterval(() => {
    if (!document.hidden) {
      refreshCurrentPage(true);
    }
  }, 15000);
}

async function triggerScan(sourceType = "SAMPLE_LOG", sampleName = null, publicDatasetName = null) {
  showNotification("Executing format-aware security threat scan...", "info");
  try {
    let payload = { source_type: sourceType };
    if (sourceType === "SAMPLE_LOG" && sampleName) {
      payload.sample = sampleName;
    } else if (sourceType === "PUBLIC_DATASET") {
      payload.public_dataset = publicDatasetName || "Linux_2k.log";
    }

    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });

    const data = await res.json();
    if (data.status === "success") {
      if (data.metrics && data.metrics.run_id) {
        activeRunId = data.metrics.run_id;
      }
      showNotification(`Scan complete! Processed ${data.metrics.lines} lines, parsed ${data.metrics.events} events (${data.metrics.coverage_pct.toFixed(1)}% coverage), generated ${data.metrics.alerts} alerts.`, "success");
      refreshCurrentPage();
    } else {
      showNotification(`Scan error: ${data.message}`, "error");
    }
  } catch (err) {
    showNotification(`Network error running scan: ${err.message}`, "error");
  }
}

async function uploadAndAnalyzeLog() {
  const fileInput = document.getElementById("input-log-file");
  if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
    showNotification("Please select a valid log file to upload.", "error");
    return;
  }

  const file = fileInput.files[0];
  if (file.size === 0) {
    showNotification("Selected file is empty (0 bytes).", "error");
    return;
  }

  showNotification(`Uploading and analyzing '${escapeHtml(file.name)}'...`, "info");
  const formData = new FormData();
  formData.append("file", file);

  try {
    const res = await fetch("/api/analyze-upload", {
      method: "POST",
      body: formData
    });

    const data = await res.json();
    if (data.status === "success") {
      if (data.metrics && data.metrics.run_id) {
        activeRunId = data.metrics.run_id;
      }
      showNotification(`Uploaded log analyzed! ${data.metrics.lines} lines read, ${data.metrics.events} parsed events (${data.metrics.coverage_pct.toFixed(1)}% coverage).`, "success");
      fileInput.value = "";
      refreshCurrentPage();
    } else {
      showNotification(`Upload analysis failed: ${data.message}`, "error");
    }
  } catch (err) {
    showNotification(`Upload error: ${err.message}`, "error");
  }
}

async function resetDatabase() {
  try {
    const res = await fetch("/api/reset", { method: "POST" });
    const data = await res.json();
    if (data.status === "success") {
      activeRunId = null;
      showNotification("Database reset complete.", "success");
      const summaryCard = document.getElementById("analysis-summary-card");
      if (summaryCard) summaryCard.style.display = "none";
      refreshCurrentPage();
    }
  } catch (err) {
    showNotification(`Error resetting database: ${err.message}`, "error");
  }
}

function refreshCurrentPage(silent = false) {
  if (currentView === "dashboard") {
    loadDashboardStats(silent);
  } else if (currentView === "alerts") {
    loadAlertsList(silent);
  } else if (currentView === "events") {
    loadEventsList(silent);
  }
}

// ===================================================
// Overview Dashboard Functions
// ===================================================

async function loadDashboardStats(silent = false) {
  try {
    let url = "/api/stats";
    if (activeRunId) {
      url += `?run_id=${encodeURIComponent(activeRunId)}`;
    }

    const res = await fetch(url);
    const json = await res.json();
    if (json.status !== "success") return;

    const stats = json.data;

    // Stat Cards
    setText("stat-total-events", (stats.total_events || 0).toLocaleString());
    setText("stat-total-alerts", (stats.total_alerts || 0).toLocaleString());
    setText("stat-critical-alerts", (stats.severity_counts?.CRITICAL || 0).toLocaleString());
    setText("stat-high-alerts", (stats.severity_counts?.HIGH || 0).toLocaleString());

    // Breakdown Counts
    setText("cnt-critical", (stats.severity_counts?.CRITICAL || 0).toLocaleString());
    setText("cnt-high", (stats.severity_counts?.HIGH || 0).toLocaleString());
    setText("cnt-medium", (stats.severity_counts?.MEDIUM || 0).toLocaleString());
    setText("cnt-low", (stats.severity_counts?.LOW || 0).toLocaleString());

    // Log Source Status & Header Pill
    let activeSrcType = "SAMPLE_LOG";
    let activeSrcName = "auth_mixed_attack.log";

    if (stats.last_run) {
      activeSrcType = stats.last_run.source_type || "SAMPLE_LOG";
      activeSrcName = stats.last_run.source_name || stats.last_run.log_source_used || "auth_mixed_attack.log";
    } else if (stats.log_source) {
      activeSrcType = stats.log_source.source_type || "SAMPLE_LOG";
      activeSrcName = stats.log_source.filename || stats.log_source.path;
    }

    setText("source-path", activeSrcName);
    
    const tagPill = document.getElementById("source-type-tag");
    if (tagPill) {
      tagPill.textContent = activeSrcType;
      const classMap = {
        "SYSTEM_LOG": "system",
        "SAMPLE_LOG": "sample",
        "PUBLIC_DATASET": "public",
        "CUSTOM_FILE": "custom"
      };
      tagPill.className = `source-type-pill ${classMap[activeSrcType] || 'sample'}`;
    }

    const dot = document.getElementById("status-dot");
    if (dot) {
      if (activeSrcType === "SYSTEM_LOG") {
        dot.classList.remove("fallback");
        dot.title = "Using live system log file";
      } else {
        dot.classList.add("fallback");
        dot.title = `Active Source: ${activeSrcType}`;
      }
    }

    // Analysis Summary Banner Card Update
    const summaryCard = document.getElementById("analysis-summary-card");
    if (summaryCard && (stats.total_events > 0 || stats.last_run)) {
      summaryCard.style.display = "block";
      const srcCodeEl = document.getElementById("summary-source-name");
      if (srcCodeEl) {
        srcCodeEl.innerHTML = `Active Log Source: <code>${escapeHtml(activeSrcName)}</code> (${escapeHtml(activeSrcType)})`;
      }

      const covPct = typeof stats.coverage_pct === "number" ? stats.coverage_pct : 100.0;
      const isSupported = stats.is_supported_format !== false && covPct >= 98.0;

      setText("sum-total-lines", (stats.total_lines_read || stats.total_events).toLocaleString());
      setText("sum-parsed-events", (stats.total_events || 0).toLocaleString());
      setText("sum-coverage-pct", `${covPct.toFixed(1)}%`);
      setText("sum-unparsed-lines", (stats.unparsed_lines || 0).toLocaleString());
      setText("sum-alerts-count", (stats.total_alerts || 0).toLocaleString());

      const eventCounts = stats.event_type_counts || {};
      const authFailures = (eventCounts.AUTH_FAILURE || 0) + (eventCounts.INVALID_USER || 0);
      const authSuccesses = eventCounts.AUTH_SUCCESS || 0;
      const invalidUsers = eventCounts.INVALID_USER || 0;
      const sudoExecs = eventCounts.SUDO_EXEC || 0;

      setText("sum-auth-failures", authFailures.toLocaleString());
      setText("sum-auth-successes", authSuccesses.toLocaleString());
      setText("sum-invalid-users", invalidUsers.toLocaleString());
      setText("sum-sudo-execs", sudoExecs.toLocaleString());

      const parseBadge = document.getElementById("summary-parse-badge");
      if (parseBadge) {
        if (!isSupported) {
          parseBadge.textContent = `${covPct.toFixed(1)}% Coverage (Low Quality)`;
          parseBadge.className = "badge badge-warning";
        } else {
          parseBadge.textContent = `${covPct.toFixed(1)}% Parsed (Verified)`;
          parseBadge.className = "badge badge-success";
        }
      }

      // Quality Warning Banner Toggle
      const warnBox = document.getElementById("analysis-quality-warning");
      const warnCovSpan = document.getElementById("warn-cov-pct");
      if (warnBox) {
        if (!isSupported) {
          warnBox.style.display = "block";
          if (warnCovSpan) warnCovSpan.textContent = `${covPct.toFixed(1)}%`;
        } else {
          warnBox.style.display = "none";
        }
      }
    }

    // Severity Bar Calculation
    renderSeverityBar(stats.severity_counts || {}, stats.total_alerts || 0);

    // Top Attacking IPs Table
    renderTable("table-top-ips", stats.top_attacking_ips, [
      { key: "src_ip", label: "Source IP", code: true },
      { key: "count", label: "Failure Count" }
    ]);

    // Top Targeted Users Table
    renderTable("table-top-users", stats.top_targeted_users, [
      { key: "username", label: "Username", code: true },
      { key: "count", label: "Failure Count" }
    ]);

    // Recent Alerts Feed
    loadRecentAlertsPreview();

  } catch (err) {
    if (!silent) console.error("Failed loading stats:", err);
  }
}

function renderSeverityBar(counts, total) {
  if (!total || total === 0) {
    setBarWidth("bar-critical", 0);
    setBarWidth("bar-high", 0);
    setBarWidth("bar-medium", 0);
    setBarWidth("bar-low", 0);
    return;
  }

  setBarWidth("bar-critical", ((counts.CRITICAL || 0) / total) * 100);
  setBarWidth("bar-high", ((counts.HIGH || 0) / total) * 100);
  setBarWidth("bar-medium", ((counts.MEDIUM || 0) / total) * 100);
  setBarWidth("bar-low", ((counts.LOW || 0) / total) * 100);
}

async function loadRecentAlertsPreview() {
  const container = document.getElementById("recent-alerts-feed");
  if (!container) return;

  try {
    let url = "/api/alerts?limit=5";
    if (activeRunId) {
      url += `&run_id=${encodeURIComponent(activeRunId)}`;
    }

    const res = await fetch(url);
    const json = await res.json();
    if (!json.alerts || json.alerts.length === 0) {
      container.innerHTML = `<p style="color: var(--text-muted); font-size: 13px; padding: 12px 0;">No security alerts detected. Run a LogSentinel threat scan to populate the dashboard.</p>`;
      return;
    }

    activeAlertsCache = json.alerts;

    container.innerHTML = json.alerts.map((alert, idx) => `
      <div style="padding: 12px 0; border-bottom: 1px solid var(--border-subtle); display: flex; justify-content: space-between; align-items: center;">
        <div>
          <span class="badge badge-${alert.severity.toLowerCase()}">${escapeHtml(alert.severity)}</span>
          <strong style="margin-left: 8px; font-size: 14px; color: var(--text-primary);">${escapeHtml(alert.rule_name)}</strong>
          <p style="font-size: 12.5px; color: var(--text-secondary); margin-top: 4px;">${escapeHtml(alert.description)}</p>
        </div>
        <div style="text-align: right; flex-shrink: 0; margin-left: 16px;">
          <div style="font-size: 11.5px; color: var(--text-muted); margin-bottom: 6px;">
            ${new Date(alert.timestamp).toLocaleTimeString()}
          </div>
          <button class="btn btn-secondary btn-xs" onclick="openAlertModalByIndex(${idx})">Inspect</button>
        </div>
      </div>
    `).join("");
  } catch (err) {
    console.error(err);
  }
}

// ===================================================
// Alerts Page Functions & Filter Listeners
// ===================================================

function initAlertsPageListeners() {
  const sevFilter = document.getElementById("filter-severity");
  const ruleFilter = document.getElementById("filter-rule");
  const ipFilter = document.getElementById("filter-ip");

  if (sevFilter) sevFilter.addEventListener("change", () => loadAlertsList());
  if (ruleFilter) ruleFilter.addEventListener("change", () => loadAlertsList());
  if (ipFilter) {
    let timeout = null;
    ipFilter.addEventListener("input", () => {
      clearTimeout(timeout);
      timeout = setTimeout(() => loadAlertsList(), 300);
    });
  }
}

async function loadAlertsList() {
  const tbody = document.getElementById("tbody-alerts");
  if (!tbody) return;

  const sev = document.getElementById("filter-severity")?.value || "";
  const rule = document.getElementById("filter-rule")?.value || "";
  const ip = document.getElementById("filter-ip")?.value || "";

  let url = "/api/alerts?limit=100";
  if (activeRunId) url += `&run_id=${encodeURIComponent(activeRunId)}`;
  if (sev) url += `&severity=${encodeURIComponent(sev)}`;
  if (rule) url += `&rule_id=${encodeURIComponent(rule)}`;
  if (ip) url += `&src_ip=${encodeURIComponent(ip)}`;

  try {
    const res = await fetch(url);
    const json = await res.json();
    if (!json.alerts || json.alerts.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 24px;">No security alerts match the selected criteria.</td></tr>`;
      return;
    }

    activeAlertsCache = json.alerts;

    tbody.innerHTML = json.alerts.map((a, idx) => `
      <tr>
        <td>#${a.id}</td>
        <td style="font-size: 12px; color: var(--text-secondary);">${new Date(a.timestamp).toLocaleString()}</td>
        <td><span class="badge badge-${a.severity.toLowerCase()}">${escapeHtml(a.severity)}</span></td>
        <td><code>${escapeHtml(a.rule_id)}</code></td>
        <td><strong style="color: var(--text-primary);">${escapeHtml(a.rule_name)}</strong></td>
        <td><code>${escapeHtml(a.source_ip || 'N/A')}</code></td>
        <td><code>${escapeHtml(a.target_user || 'N/A')}</code></td>
        <td>
          <button class="btn btn-secondary btn-xs" onclick="openAlertModalByIndex(${idx})">Inspect</button>
        </td>
      </tr>
    `).join("");
  } catch (err) {
    console.error(err);
  }
}

// ===================================================
// Events Page Functions & Filter Listeners
// ===================================================

function initEventsPageListeners() {
  const typeFilter = document.getElementById("filter-event-type");
  const sourceFilter = document.getElementById("filter-source-type");
  const searchInput = document.getElementById("input-search-events");

  if (typeFilter) typeFilter.addEventListener("change", () => loadEventsList());
  if (sourceFilter) sourceFilter.addEventListener("change", () => loadEventsList());
  if (searchInput) {
    let timeout = null;
    searchInput.addEventListener("input", () => {
      clearTimeout(timeout);
      timeout = setTimeout(() => loadEventsList(), 300);
    });
  }
}

async function loadEventsList() {
  const tbody = document.getElementById("tbody-events");
  if (!tbody) return;

  const type = document.getElementById("filter-event-type")?.value || "";
  const source = document.getElementById("filter-source-type")?.value || "";
  const search = document.getElementById("input-search-events")?.value || "";

  let url = "/api/events?limit=100";
  if (activeRunId) url += `&run_id=${encodeURIComponent(activeRunId)}`;
  if (type) url += `&event_type=${encodeURIComponent(type)}`;
  if (source) url += `&source_type=${encodeURIComponent(source)}`;
  if (search) url += `&search=${encodeURIComponent(search)}`;

  try {
    const res = await fetch(url);
    const json = await res.json();
    if (!json.events || json.events.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 24px;">No security events found.</td></tr>`;
      return;
    }

    tbody.innerHTML = json.events.map(ev => `
      <tr>
        <td>#${ev.id}</td>
        <td style="font-size: 12px; color: var(--text-secondary);">${new Date(ev.timestamp).toLocaleString()}</td>
        <td><span class="source-type-pill ${ev.source_type === 'SYSTEM_LOG' ? 'system' : ev.source_type === 'SAMPLE_LOG' ? 'sample' : ''}">${escapeHtml(ev.source_type || 'SAMPLE_LOG')}</span></td>
        <td><code>${escapeHtml(ev.service || 'sshd')}</code></td>
        <td><span class="badge" style="background: #eef2ff; color: #4f46e5; border: 1px solid #c7d2fe;">${escapeHtml(ev.event_type)}</span></td>
        <td><code>${escapeHtml(ev.username || 'N/A')}</code></td>
        <td><code>${escapeHtml(ev.src_ip || 'N/A')}</code></td>
        <td><div class="raw-code">${escapeHtml(ev.raw_line)}</div></td>
      </tr>
    `).join("");
  } catch (err) {
    console.error(err);
  }
}

// ===================================================
// Modal Alert Inspector
// ===================================================

function openAlertModalByIndex(index) {
  const alert = activeAlertsCache[index];
  if (!alert) return;

  const modal = document.getElementById("modal-alert-detail");
  if (!modal) return;

  setText("modal-rule-name", alert.rule_name);
  setText("modal-rule-id", alert.rule_id);
  setText("modal-timestamp", new Date(alert.timestamp).toLocaleString());
  setText("modal-source-ip", alert.source_ip || "N/A");
  setText("modal-target-user", alert.target_user || "N/A");
  setText("modal-event-count", alert.event_count || 1);
  setText("modal-description", alert.description);
  setText("modal-recommendation", alert.recommendation || "Review security logs.");

  const badge = document.getElementById("modal-severity-badge");
  if (badge) {
    badge.textContent = alert.severity;
    badge.className = `badge badge-${alert.severity.toLowerCase()}`;
  }

  const evBox = document.getElementById("modal-evidence-json");
  if (evBox) {
    const jsonStr = alert.evidence ? JSON.stringify(alert.evidence, null, 2) : "{}";
    evBox.querySelector("code").textContent = jsonStr;
  }

  modal.style.display = "flex";
}

// ===================================================
// Utility Helpers
// ===================================================

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function setBarWidth(id, pct) {
  const el = document.getElementById(id);
  if (el) el.style.width = `${pct}%`;
}

function renderTable(tableId, data, columns) {
  const tbody = document.querySelector(`#${tableId} tbody`);
  if (!tbody) return;

  if (!data || data.length === 0) {
    tbody.innerHTML = `<tr><td colspan="${columns.length}" style="text-align: center; color: var(--text-muted); padding: 12px;">No data available</td></tr>`;
    return;
  }

  tbody.innerHTML = data.map(row => `
    <tr>
      ${columns.map(col => {
        const val = escapeHtml(String(row[col.key] ?? 'N/A'));
        return col.code ? `<td><code>${val}</code></td>` : `<td>${val}</td>`;
      }).join("")}
    </tr>
  `).join("");
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str).replace(/[&<>"']/g, m => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
  })[m]);
}

function showNotification(msg, type = "info") {
  const toast = document.createElement("div");
  toast.style.cssText = `
    position: fixed; bottom: 20px; right: 20px; z-index: 99999;
    padding: 12px 20px; border-radius: 10px; font-weight: 600; font-size: 13px;
    color: #fff; background: ${type === 'error' ? '#ef4444' : type === 'success' ? '#10b981' : '#4f46e5'};
    box-shadow: 0 4px 14px rgba(15, 23, 42, 0.15); transition: all 0.3s ease;
  `;
  toast.textContent = msg;
  document.body.appendChild(toast);
  setTimeout(() => toast.remove(), 4000);
}
