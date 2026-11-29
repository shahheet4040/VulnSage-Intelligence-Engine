DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VulnSage | Evidence-Driven Vulnerability Intelligence</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #090d16;
      --card-bg: #111726;
      --card-border: #1e293b;
      --card-hover: #162035;
      --accent: #06b6d4;
      --accent-dim: rgba(6, 182, 212, 0.15);
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --text-dim: #64748b;
      --critical: #ef4444;
      --critical-bg: rgba(239, 68, 68, 0.15);
      --high: #f97316;
      --high-bg: rgba(249, 115, 22, 0.15);
      --medium: #f59e0b;
      --medium-bg: rgba(245, 158, 11, 0.15);
      --low: #10b981;
      --low-bg: rgba(16, 185, 129, 0.15);
      --info: #3b82f6;
      --radius: 10px;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      line-height: 1.5;
    }

    /* Layout */
    .app-container { display: flex; height: 100vh; overflow: hidden; }
    .sidebar {
      width: 260px;
      background: #0c1220;
      border-right: 1px solid var(--card-border);
      display: flex;
      flex-direction: column;
      flex-shrink: 0;
    }
    .brand {
      padding: 24px 20px;
      display: flex;
      align-items: center;
      gap: 12px;
      border-bottom: 1px solid var(--card-border);
    }
    .brand-icon {
      width: 38px;
      height: 38px;
      border-radius: 8px;
      background: linear-gradient(135deg, #06b6d4, #3b82f6);
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 800;
      font-size: 18px;
      color: #fff;
      box-shadow: 0 0 15px rgba(6, 182, 212, 0.4);
    }
    .brand-text h1 { font-size: 17px; font-weight: 700; letter-spacing: -0.3px; }
    .brand-text span { font-size: 11px; color: var(--accent); font-family: 'JetBrains Mono', monospace; }

    .nav-links { list-style: none; padding: 16px 12px; flex: 1; }
    .nav-links li { margin-bottom: 4px; }
    .nav-item {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 10px 14px;
      border-radius: var(--radius);
      color: var(--text-muted);
      text-decoration: none;
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .nav-item:hover { background: var(--card-bg); color: var(--text); }
    .nav-item.active {
      background: var(--accent-dim);
      color: var(--accent);
      border: 1px solid rgba(6, 182, 212, 0.3);
    }

    .main-content {
      flex: 1;
      display: flex;
      flex-direction: column;
      overflow-y: auto;
    }

    header {
      padding: 18px 32px;
      border-bottom: 1px solid var(--card-border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: rgba(12, 18, 32, 0.7);
      backdrop-filter: blur(12px);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .header-title h2 { font-size: 19px; font-weight: 700; }
    .header-title p { font-size: 12px; color: var(--text-muted); }
    .header-actions { display: flex; gap: 10px; align-items: center; }

    .btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 16px;
      border-radius: var(--radius);
      font-size: 13px;
      font-weight: 600;
      border: none;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .btn-primary {
      background: #06b6d4;
      color: #041018;
    }
    .btn-primary:hover { background: #22d3ee; box-shadow: 0 0 12px rgba(6, 182, 212, 0.4); }
    .btn-outline {
      background: transparent;
      color: var(--text);
      border: 1px solid var(--card-border);
    }
    .btn-outline:hover { background: var(--card-bg); border-color: var(--text-dim); }

    .content-body { padding: 32px; flex: 1; }

    /* Cards & Grids */
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
      margin-bottom: 28px;
    }
    .stat-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      padding: 20px;
      border-radius: var(--radius);
      position: relative;
      overflow: hidden;
    }
    .stat-label { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-muted); }
    .stat-value { font-size: 28px; font-weight: 800; margin-top: 6px; font-family: 'JetBrains Mono', monospace; }
    .stat-pill {
      position: absolute;
      top: 18px;
      right: 18px;
      font-size: 11px;
      padding: 2px 8px;
      border-radius: 12px;
      font-weight: 600;
    }

    /* Severity badges */
    .badge-critical { background: var(--critical-bg); color: var(--critical); border: 1px solid rgba(239, 68, 68, 0.4); }
    .badge-high { background: var(--high-bg); color: var(--high); border: 1px solid rgba(249, 115, 22, 0.4); }
    .badge-medium { background: var(--medium-bg); color: var(--medium); border: 1px solid rgba(245, 158, 11, 0.4); }
    .badge-low { background: var(--low-bg); color: var(--low); border: 1px solid rgba(16, 185, 129, 0.4); }

    /* Findings List */
    .findings-container { display: flex; flex-direction: column; gap: 12px; }
    .finding-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: var(--radius);
      padding: 18px 22px;
      transition: all 0.15s ease;
      cursor: pointer;
    }
    .finding-card:hover { background: var(--card-hover); border-color: #334155; }
    .finding-card.active { border-color: var(--accent); }

    .finding-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }
    .finding-title-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
    .finding-title { font-size: 15px; font-weight: 700; color: #fff; }
    .finding-score-chip {
      padding: 4px 10px;
      border-radius: 6px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 13px;
      font-weight: 700;
    }

    .finding-meta {
      display: flex;
      gap: 18px;
      margin-top: 10px;
      font-size: 12px;
      color: var(--text-muted);
      align-items: center;
      flex-wrap: wrap;
    }
    .meta-item { display: flex; align-items: center; gap: 6px; }
    .meta-item code {
      font-family: 'JetBrains Mono', monospace;
      color: var(--accent);
      background: rgba(6, 182, 212, 0.1);
      padding: 1px 6px;
      border-radius: 4px;
    }

    .evidence-drawer {
      margin-top: 16px;
      padding-top: 16px;
      border-top: 1px solid var(--card-border);
      display: none;
    }
    .evidence-drawer.open { display: block; animation: fadeIn 0.2s ease; }

    @keyframes fadeIn { from { opacity: 0; transform: translateY(-4px); } to { opacity: 1; transform: translateY(0); } }

    .evidence-item {
      background: #090e18;
      border: 1px solid #1e293b;
      border-radius: 8px;
      padding: 14px;
      margin-bottom: 10px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 12px;
    }
    .evidence-header {
      display: flex;
      justify-content: space-between;
      color: var(--text-muted);
      margin-bottom: 8px;
      font-size: 11px;
    }
    .sha-tag { color: #a855f7; word-break: break-all; }

    /* Form controls */
    .form-group { margin-bottom: 18px; }
    .form-label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; color: var(--text-muted); }
    .form-input, .form-textarea {
      width: 100%;
      background: #090e18;
      border: 1px solid var(--card-border);
      padding: 10px 14px;
      border-radius: var(--radius);
      color: var(--text);
      font-size: 13px;
      font-family: 'JetBrains Mono', monospace;
      outline: none;
      transition: border 0.15s;
    }
    .form-input:focus, .form-textarea:focus { border-color: var(--accent); box-shadow: 0 0 10px var(--accent-dim); }

    .tab-section { display: none; }
    .tab-section.active { display: block; }

    .tag {
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 4px;
      background: #1e293b;
      color: var(--text-muted);
    }
    .tag-blue { background: rgba(59, 130, 246, 0.15); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.3); }
    .tag-purple { background: rgba(168, 85, 247, 0.15); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.3); }
  </style>
</head>
<body>
<div class="app-container">
  <!-- Sidebar -->
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-icon">V</div>
      <div class="brand-text">
        <h1>VulnSage</h1>
        <span>INTEL ENGINE</span>
      </div>
    </div>
    <ul class="nav-links">
      <li><div class="nav-item active" onclick="switchTab('dashboard')"><span>📊</span> Dashboard</div></li>
      <li><div class="nav-item" onclick="switchTab('findings')"><span>🛡️</span> Findings & Evidence</div></li>
      <li><div class="nav-item" onclick="switchTab('scan')"><span>🚀</span> Assessment Studio</div></li>
      <li><div class="nav-item" onclick="switchTab('doctor')"><span>🩺</span> Diagnostics & Repair</div></li>
      <li><div class="nav-item" onclick="switchTab('history')"><span>📜</span> Report Archive</div></li>
    </ul>
    <div style="padding: 16px 20px; border-top: 1px solid var(--card-border); font-size: 11px; color: var(--text-dim);">
      VulnSage Engine v0.1.0<br>
      Host: <code style="color: var(--accent)">127.0.0.1:8000</code>
    </div>
  </aside>

  <!-- Main Content Area -->
  <main class="main-content">
    <header>
      <div class="header-title">
        <h2 id="tab-heading">Vulnerability Intelligence Dashboard</h2>
        <p id="tab-subheading">Evidence-grounded observations and correlated findings</p>
      </div>
      <div class="header-actions">
        <select id="report-selector" class="form-input" style="width: auto; padding: 6px 12px; font-size: 12px;" onchange="loadSelectedReport()">
          <option value="latest_report.json">latest_report.json</option>
        </select>
        <button class="btn btn-outline" onclick="runDemo()">⚡ Run Demo</button>
      </div>
    </header>

    <div class="content-body">
      <!-- Tab 1: Dashboard -->
      <section id="tab-dashboard" class="tab-section active">
        <div class="stats-grid">
          <div class="stat-card">
            <span class="stat-label">Total Findings</span>
            <div class="stat-value" id="stat-total" style="color: var(--text)">--</div>
            <span class="stat-pill tag-blue">Correlated</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">Critical Risk</span>
            <div class="stat-value" id="stat-critical" style="color: var(--critical)">--</div>
            <span class="stat-pill badge-critical">≥ 85 pts</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">High Risk</span>
            <div class="stat-value" id="stat-high" style="color: var(--high)">--</div>
            <span class="stat-pill badge-high">65-84 pts</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">Temporal Drift</span>
            <div class="stat-value" id="stat-history" style="color: var(--accent); font-size: 20px;">--</div>
            <span class="stat-pill tag">New / Persist / Resolv</span>
          </div>
        </div>

        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
          <h3 style="font-size: 16px; font-weight: 700;">Top Prioritised Findings</h3>
          <button class="btn btn-outline" onclick="switchTab('findings')">View All Findings →</button>
        </div>
        <div id="top-findings-list" class="findings-container">
          <p style="color: var(--text-muted); font-size: 13px;">Loading assessment data...</p>
        </div>
      </section>

      <!-- Tab 2: Findings -->
      <section id="tab-findings" class="tab-section">
        <div style="display: flex; gap: 12px; margin-bottom: 20px; align-items: center;">
          <input type="text" id="finding-search" class="form-input" placeholder="Search by asset, CVE, title, or service..." oninput="filterFindings()" style="flex: 1;">
          <select id="finding-filter" class="form-input" style="width: 180px;" onchange="filterFindings()">
            <option value="all">All Severities</option>
            <option value="critical">Critical (≥ 85)</option>
            <option value="high">High (65-84)</option>
            <option value="medium">Medium (40-64)</option>
            <option value="low">Low (< 40)</option>
          </select>
        </div>
        <div id="all-findings-list" class="findings-container"></div>
      </section>

      <!-- Tab 3: Scan Studio -->
      <section id="tab-scan" class="tab-section">
        <div style="max-width: 680px; background: var(--card-bg); border: 1px solid var(--card-border); border-radius: var(--radius); padding: 28px;">
          <h3 style="font-size: 18px; font-weight: 700; margin-bottom: 6px;">Target Scope & Assessment Studio</h3>
          <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 22px;">VulnSage enforces explicit scope governance before invoking active scanner adapters.</p>

          <div class="form-group">
            <label class="form-label">Authorized By</label>
            <input type="text" id="scan-author" class="form-input" value="Lab Owner" placeholder="e.g. Infrastructure Owner">
          </div>
          <div class="form-group">
            <label class="form-label">Assessment Purpose</label>
            <input type="text" id="scan-purpose" class="form-input" value="Local vulnerability assessment lab" placeholder="e.g. Pre-production validation">
          </div>
          <div class="form-group">
            <label class="form-label">Target IPs / Hostnames (Comma separated)</label>
            <input type="text" id="scan-targets" class="form-input" value="127.0.0.1, localhost" placeholder="e.g. 192.168.1.10, lab.internal.test">
          </div>
          <div class="form-group">
            <label class="form-label">Excluded Targets (Optional)</label>
            <input type="text" id="scan-excluded" class="form-input" placeholder="e.g. 192.168.1.1">
          </div>
          <div class="form-group" style="margin-top: 24px; padding: 14px; background: rgba(6, 182, 212, 0.08); border: 1px solid rgba(6, 182, 212, 0.25); border-radius: 8px;">
            <label style="display: flex; gap: 10px; align-items: center; cursor: pointer;">
              <input type="checkbox" id="scan-confirm" style="width: 18px; height: 18px; accent-color: var(--accent);">
              <span style="font-size: 13px; font-weight: 600;">I confirm I have explicit written authorization for all targets (--confirm-scope)</span>
            </label>
          </div>
          <div style="display: flex; gap: 12px; margin-top: 20px;">
            <button class="btn btn-primary" onclick="launchAssessment()" id="btn-launch-scan">🚀 Launch Assessment</button>
            <button class="btn btn-outline" onclick="runDemo()">⚡ Run Offline Demo</button>
          </div>
          <div id="scan-status" style="margin-top: 18px; font-size: 13px; font-family: 'JetBrains Mono', monospace; display: none;"></div>
        </div>
      </section>

      <!-- Tab 4: Doctor / Diagnostics -->
      <section id="tab-doctor" class="tab-section">
        <div style="max-width: 800px;">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
            <div>
              <h3 style="font-size: 18px; font-weight: 700;">System Health & Tool Diagnostics</h3>
              <p style="font-size: 13px; color: var(--text-muted);">Real-time environment checks, tool availability, and snapshot auto-repair</p>
            </div>
            <button class="btn btn-primary" onclick="loadDoctor()">🔄 Refresh Diagnostics</button>
          </div>
          <div id="doctor-content" style="background: var(--card-bg); border: 1px solid var(--card-border); border-radius: var(--radius); padding: 24px;">
            Loading diagnostics...
          </div>
        </div>
      </section>

      <!-- Tab 5: History -->
      <section id="tab-history" class="tab-section">
        <h3 style="font-size: 18px; font-weight: 700; margin-bottom: 6px;">Generated Assessment Reports</h3>
        <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 20px;">Browse past snapshots to inspect how vulnerabilities evolved across runs.</p>
        <div id="reports-list" style="display: flex; flex-direction: column; gap: 10px;"></div>
      </section>
    </div>
  </main>
</div>

<script>
let currentReport = null;

async function fetchReportList() {
  try {
    const res = await fetch('/api/reports');
    const data = await res.json();
    const sel = document.getElementById('report-selector');
    sel.innerHTML = '';
    const list = document.getElementById('reports-list');
    list.innerHTML = '';

    data.reports.forEach(r => {
      const opt = document.createElement('option');
      opt.value = r;
      opt.textContent = r;
      sel.appendChild(opt);

      const item = document.createElement('div');
      item.className = 'finding-card';
      item.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <div>
            <strong style="color: #fff; font-size: 14px;">📄 ${r}</strong>
          </div>
          <button class="btn btn-outline" style="padding: 4px 10px; font-size: 12px;" onclick="loadReportByName('${r}')">Inspect</button>
        </div>
      `;
      list.appendChild(item);
    });

    if (data.reports.length > 0) {
      loadReportByName(data.reports[0]);
    }
  } catch(e) {
    console.error('Failed to load reports', e);
  }
}

async function loadReportByName(name) {
  try {
    const res = await fetch('/api/reports/' + name);
    currentReport = await res.json();
    document.getElementById('report-selector').value = name;
    renderDashboard();
    renderFindings();
  } catch(e) {
    console.error(e);
  }
}

function loadSelectedReport() {
  const name = document.getElementById('report-selector').value;
  loadReportByName(name);
}

function renderDashboard() {
  if (!currentReport) return;
  const findings = currentReport.findings || [];
  const summary = currentReport.summary || {};
  const history = currentReport.history || {};

  document.getElementById('stat-total').textContent = findings.length;

  let crit = 0, high = 0;
  findings.forEach(f => {
    const lvl = (f.risk && f.risk.level) || 'low';
    if (lvl === 'critical') crit++;
    if (lvl === 'high') high++;
  });
  document.getElementById('stat-critical').textContent = crit;
  document.getElementById('stat-high').textContent = high;

  const n = (history.new || []).length;
  const p = (history.persistent || []).length;
  const r = (history.resolved || []).length;
  document.getElementById('stat-history').textContent = `${n} / ${p} / ${r}`;

  // Render top 5 findings
  const topList = document.getElementById('top-findings-list');
  topList.innerHTML = '';
  findings.slice(0, 5).forEach((f, idx) => {
    topList.appendChild(createFindingCard(f, idx));
  });
}

function renderFindings() {
  if (!currentReport) return;
  const list = document.getElementById('all-findings-list');
  list.innerHTML = '';
  const findings = currentReport.findings || [];
  findings.forEach((f, idx) => {
    list.appendChild(createFindingCard(f, idx));
  });
}

function createFindingCard(f, idx) {
  const div = document.createElement('div');
  div.className = 'finding-card';
  const risk = f.risk || { score: 0, level: 'low', reasons: [] };
  const badgeClass = 'badge-' + (risk.level || 'low');
  const triageTag = f.source_count > 1 ? '<span class="tag tag-purple">Multi-Source</span>' : '<span class="tag">Single-Source</span>';

  div.innerHTML = `
    <div class="finding-header" onclick="toggleEvidence(${idx})">
      <div>
        <div class="finding-title-row">
          <span class="finding-score-chip ${badgeClass}">${risk.score} / 100 (${risk.level.toUpperCase()})</span>
          <span class="finding-title">${f.title || 'Observation'}</span>
          ${triageTag}
        </div>
        <div class="finding-meta">
          <span class="meta-item">Host: <code>${f.asset}</code></span>
          ${f.vuln_id ? `<span class="meta-item">ID: <code>${f.vuln_id}</code></span>` : ''}
          <span class="meta-item">Sources: <strong>${(f.sources || []).join(', ')}</strong></span>
          <span class="meta-item">Confidence: <strong>${Math.round(f.confidence_indicator * 100)}%</strong></span>
        </div>
      </div>
      <span style="color: var(--text-dim); font-size: 18px;">▼</span>
    </div>
    <div class="evidence-drawer" id="drawer-${idx}">
      <div style="margin-bottom: 12px; font-size: 13px; color: var(--text-muted);">
        <strong style="color: #fff;">Prioritisation Rationale:</strong>
        <ul style="margin-left: 20px; margin-top: 4px;">
          ${(risk.reasons || []).map(r => `<li>${r}</li>`).join('')}
        </ul>
      </div>
      <strong style="color: #fff; font-size: 13px; display: block; margin-bottom: 8px;">Cryptographic Evidence Provenance (${(f.evidence || []).length} observations):</strong>
      ${(f.evidence || []).map(ev => `
        <div class="evidence-item">
          <div class="evidence-header">
            <span>Source: <strong style="color: #38bdf8;">${ev.source}</strong> | Timestamp: ${ev.observed_at || 'N/A'}</span>
            <span class="sha-tag">SHA-256: ${(ev.evidence_sha256 || '').substring(0, 16)}...</span>
          </div>
          <div style="color: #e2e8f0; white-space: pre-wrap; font-size: 12px;">${ev.evidence}</div>
        </div>
      `).join('')}
    </div>
  `;
  return div;
}

function toggleEvidence(idx) {
  const drawer = document.getElementById('drawer-' + idx);
  if (drawer) drawer.classList.toggle('open');
}

function filterFindings() {
  if (!currentReport) return;
  const q = document.getElementById('finding-search').value.toLowerCase();
  const filter = document.getElementById('finding-filter').value;
  const list = document.getElementById('all-findings-list');
  list.innerHTML = '';

  const filtered = (currentReport.findings || []).filter(f => {
    const lvl = (f.risk && f.risk.level) || 'low';
    if (filter !== 'all' && lvl !== filter) return false;
    const txt = `${f.asset} ${f.title} ${f.vuln_id || ''} ${(f.sources || []).join(' ')}`.toLowerCase();
    return txt.includes(q);
  });

  filtered.forEach((f, idx) => list.appendChild(createFindingCard(f, idx)));
}

async function runDemo() {
  try {
    const res = await fetch('/api/demo', { method: 'POST' });
    const data = await res.json();
    alert('Demo assessment complete! Loading report...');
    await fetchReportList();
    loadReportByName('vulnsage_demo_report.json');
  } catch(e) {
    alert('Error running demo: ' + e);
  }
}

async function launchAssessment() {
  const confirmed = document.getElementById('scan-confirm').checked;
  if (!confirmed) {
    alert('Please confirm that you have written authorization before launching an active assessment.');
    return;
  }
  const targets = document.getElementById('scan-targets').value.split(',').map(s => s.trim()).filter(Boolean);
  const excluded = document.getElementById('scan-excluded').value.split(',').map(s => s.trim()).filter(Boolean);
  const author = document.getElementById('scan-author').value;
  const purpose = document.getElementById('scan-purpose').value;

  const btn = document.getElementById('btn-launch-scan');
  const status = document.getElementById('scan-status');
  btn.disabled = true;
  btn.textContent = '⏳ Scanning...';
  status.style.display = 'block';
  status.textContent = 'Running assessment pipeline across ' + targets.length + ' target(s)...';

  try {
    const res = await fetch('/api/assess', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        authorised_by: author,
        purpose: purpose,
        targets: targets,
        excluded_targets: excluded,
        confirmed: true
      })
    });
    const result = await res.json();
    if (res.ok) {
      status.textContent = 'Assessment complete: ' + result.summary.findings + ' findings generated!';
      await fetchReportList();
      loadReportByName('latest_report.json');
      switchTab('dashboard');
    } else {
      status.textContent = 'Error: ' + result.detail;
    }
  } catch(e) {
    status.textContent = 'Error: ' + e;
  } finally {
    btn.disabled = false;
    btn.textContent = '🚀 Launch Assessment';
  }
}

async function loadDoctor() {
  const doc = document.getElementById('doctor-content');
  doc.innerHTML = 'Running live diagnostics...';
  try {
    const res = await fetch('/api/doctor');
    const d = await res.json();
    let html = `
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 20px;">
        <div style="background: #090e18; padding: 16px; border-radius: 8px; border: 1px solid var(--card-border);">
          <span style="font-size: 11px; color: var(--text-muted); text-transform: uppercase;">Python Runtime</span>
          <div style="font-size: 18px; font-weight: 700; margin-top: 4px; color: var(--accent);">${d.python_version}</div>
        </div>
        <div style="background: #090e18; padding: 16px; border-radius: 8px; border: 1px solid var(--card-border);">
          <span style="font-size: 11px; color: var(--text-muted); text-transform: uppercase;">Report Storage</span>
          <div style="font-size: 18px; font-weight: 700; margin-top: 4px; color: #10b981;">Writable (${d.reports_dir})</div>
        </div>
      </div>
      <h4 style="font-size: 14px; margin-bottom: 12px; font-weight: 700;">Installed Scanner Adapters:</h4>
    `;
    for (const [tool, meta] of Object.entries(d.tools)) {
      const avail = meta.available;
      html += `
        <div style="background: #090e18; border: 1px solid var(--card-border); padding: 14px; border-radius: 8px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center;">
          <div>
            <strong style="color: #fff; font-size: 14px;">${tool}</strong> - <span style="color: var(--text-muted); font-size: 12px;">${meta.description}</span>
            <div style="font-size: 11px; color: var(--text-dim); margin-top: 4px;">Install: <code>${meta.install_command}</code></div>
          </div>
          <span class="tag ${avail ? 'badge-low' : 'badge-high'}">${avail ? 'INSTALLED' : 'NOT FOUND'}</span>
        </div>
      `;
    }
    html += `
      <div style="margin-top: 20px;">
        <button class="btn btn-outline" onclick="repairStorage()">🛠️ Auto-Repair & Quarantine Corrupted Snapshots</button>
      </div>
    `;
    doc.innerHTML = html;
  } catch(e) {
    doc.innerHTML = 'Error running diagnostics: ' + e;
  }
}

async function repairStorage() {
  try {
    const res = await fetch('/api/doctor/repair', { method: 'POST' });
    const r = await res.json();
    alert(r.message || 'Storage verified and repaired!');
    loadDoctor();
  } catch(e) {
    alert('Repair error: ' + e);
  }
}

function switchTab(name) {
  document.querySelectorAll('.tab-section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));
  const target = document.getElementById('tab-' + name);
  if (target) target.classList.add('active');

  const titles = {
    dashboard: 'Vulnerability Intelligence Dashboard',
    findings: 'Correlated Findings & Evidence Provenance',
    scan: 'Assessment Studio & Scope Governance',
    doctor: 'System Diagnostics & Auto-Repair',
    history: 'Historical Report Archives'
  };
  document.getElementById('tab-heading').textContent = titles[name] || 'VulnSage Intelligence Engine';

  if (name === 'doctor') loadDoctor();
  if (name === 'history') fetchReportList();
}

window.addEventListener('DOMContentLoaded', () => {
  fetchReportList();
});
</script>
</body>
</html>
"""
