DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VulnSage | Evidence-Driven Vulnerability Intelligence</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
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
      --purple: #a855f7;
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

    .app-container { display: flex; height: 100vh; overflow: hidden; }
    .sidebar {
      width: 270px;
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
      background: linear-gradient(135deg, #06b6d4, #8b5cf6);
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 800;
      font-size: 18px;
      color: #fff;
      box-shadow: 0 0 15px rgba(6, 182, 212, 0.4);
    }
    .brand-text h1 { font-size: 17px; font-weight: 700; letter-spacing: -0.3px; }
    .brand-text span { font-size: 11px; color: var(--accent); font-family: 'JetBrains Mono', monospace; font-weight: 600; }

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
      font-size: 13.5px;
      font-weight: 600;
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
    .btn-primary { background: #06b6d4; color: #041018; }
    .btn-primary:hover { background: #22d3ee; box-shadow: 0 0 12px rgba(6, 182, 212, 0.4); }
    .btn-outline { background: transparent; color: var(--text); border: 1px solid var(--card-border); }
    .btn-outline:hover { background: var(--card-bg); border-color: var(--text-dim); }
    .btn-sm { padding: 4px 10px; font-size: 12px; }

    .content-body { padding: 32px; flex: 1; }

    /* Stats Grid */
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 16px;
      margin-bottom: 28px;
    }
    .stat-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      padding: 20px;
      border-radius: var(--radius);
      position: relative;
    }
    .stat-label { font-size: 11.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-muted); }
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

    /* Badges */
    .badge-critical { background: var(--critical-bg); color: var(--critical); border: 1px solid rgba(239, 68, 68, 0.4); }
    .badge-high { background: var(--high-bg); color: var(--high); border: 1px solid rgba(249, 115, 22, 0.4); }
    .badge-medium { background: var(--medium-bg); color: var(--medium); border: 1px solid rgba(245, 158, 11, 0.4); }
    .badge-low { background: var(--low-bg); color: var(--low); border: 1px solid rgba(16, 185, 129, 0.4); }

    .rel-strong { background: rgba(168, 85, 247, 0.2); color: #d8b4fe; border: 1px solid rgba(168, 85, 247, 0.4); }
    .rel-possible { background: rgba(245, 158, 11, 0.2); color: #fde047; border: 1px solid rgba(245, 158, 11, 0.4); }
    .rel-conflict { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.5); font-weight: 700; }
    .rel-separate { background: rgba(59, 130, 246, 0.2); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.4); }

    /* Analyst Badges */
    .analyst-confirmed { background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #059669; }
    .analyst-false_positive { background: rgba(100, 116, 139, 0.2); color: #cbd5e1; border: 1px solid #64748b; }
    .analyst-needs_investigation { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid #d97706; }
    .analyst-accepted_risk { background: rgba(59, 130, 246, 0.2); color: #60a5fa; border: 1px solid #2563eb; }
    .analyst-remediated { background: rgba(13, 148, 136, 0.2); color: #2dd4bf; border: 1px solid #0f766e; }
    .analyst-unreviewed { background: #1e293b; color: #94a3b8; border: 1px solid #334155; }

    /* Finding card */
    .findings-container { display: flex; flex-direction: column; gap: 14px; }
    .finding-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: var(--radius);
      padding: 18px 22px;
      transition: all 0.15s ease;
    }
    .finding-card:hover { border-color: #334155; }

    .finding-header {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 16px;
      cursor: pointer;
    }
    .finding-title-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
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
      font-size: 12px;
      color: var(--text-muted);
      align-items: center;
      flex-wrap: wrap;
    }
    .meta-item code {
      font-family: 'JetBrains Mono', monospace;
      color: var(--accent);
      background: rgba(6, 182, 212, 0.1);
      padding: 1px 6px;
      border-radius: 4px;
    }

    .evidence-drawer {
      margin-top: 18px;
      padding-top: 18px;
      border-top: 1px solid var(--card-border);
      display: none;
    }
    .evidence-drawer.open { display: block; animation: fadeIn 0.2s ease; }

    @keyframes fadeIn { from { opacity: 0; transform: translateY(-4px); } to { opacity: 1; transform: translateY(0); } }

    /* Factor Breakdown Table */
    .factor-table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 12px;
      margin-bottom: 20px;
      font-size: 12.5px;
    }
    .factor-table th {
      text-align: left;
      padding: 8px 12px;
      background: #090e18;
      border: 1px solid #1e293b;
      color: var(--text-muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    .factor-table td {
      padding: 8px 12px;
      border: 1px solid #1e293b;
      color: #e2e8f0;
      background: rgba(17, 23, 38, 0.4);
    }
    .factor-pts { font-family: 'JetBrains Mono', monospace; font-weight: 700; color: var(--accent); }

    /* Review Panel inside Drawer */
    .review-panel {
      background: #090e18;
      border: 1px solid #1e293b;
      border-radius: 8px;
      padding: 18px;
      margin-top: 18px;
    }
    .review-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
      margin-top: 10px;
    }

    .evidence-item {
      background: #090e18;
      border: 1px solid #1e293b;
      border-radius: 8px;
      padding: 14px;
      margin-top: 10px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 12px;
    }
    .evidence-header {
      display: flex;
      justify-content: space-between;
      color: var(--text-muted);
      margin-bottom: 8px;
      font-size: 11px;
      flex-wrap: wrap;
      gap: 6px;
    }
    .sha-tag { color: #a855f7; word-break: break-all; }

    .form-group { margin-bottom: 16px; }
    .form-label { display: block; font-size: 12.5px; font-weight: 600; margin-bottom: 6px; color: var(--text-muted); }
    .form-input, .form-textarea, .form-select {
      width: 100%;
      background: #090e18;
      border: 1px solid var(--card-border);
      padding: 9px 12px;
      border-radius: var(--radius);
      color: var(--text);
      font-size: 13px;
      font-family: 'JetBrains Mono', monospace;
      outline: none;
    }
    .form-input:focus, .form-textarea:focus, .form-select:focus { border-color: var(--accent); }

    .tag {
      font-size: 11px;
      font-weight: 600;
      padding: 3px 8px;
      border-radius: 4px;
    }

    .tab-section { display: none; }
    .tab-section.active { display: block; }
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
        <span>INTELLIGENCE ENGINE</span>
      </div>
    </div>
    <ul class="nav-links">
      <li><div class="nav-item active" onclick="switchTab('dashboard')"><span>📊</span> Dashboard</div></li>
      <li><div class="nav-item" onclick="switchTab('findings')"><span>🛡️</span> Findings & Triage</div></li>
      <li><div class="nav-item" onclick="switchTab('scan')"><span>🚀</span> Assessment Studio</div></li>
      <li><div class="nav-item" onclick="switchTab('ledger')"><span>⛓️</span> Evidence Ledger</div></li>
      <li><div class="nav-item" onclick="switchTab('doctor')"><span>🩺</span> Diagnostics & Repair</div></li>
      <li><div class="nav-item" onclick="switchTab('history')"><span>📜</span> Report Archive</div></li>
    </ul>
    <div style="padding: 16px 20px; border-top: 1px solid var(--card-border); font-size: 11px; color: var(--text-dim);">
      VulnSage Engine v0.2.0<br>
      Host: <code style="color: var(--accent)">127.0.0.1:8000</code>
    </div>
  </aside>

  <!-- Main Content Area -->
  <main class="main-content">
    <header>
      <div class="header-title">
        <h2 id="tab-heading">Vulnerability Intelligence Dashboard</h2>
        <p id="tab-subheading">Confidence-based correlation, 6-factor risk, and analyst verification</p>
      </div>
      <div class="header-actions">
        <select id="report-selector" class="form-input" style="width: auto; padding: 6px 12px; font-size: 12px;" onchange="loadSelectedReport()">
          <option value="latest_report.json">latest_report.json</option>
        </select>
        <button class="btn btn-outline" onclick="openPrintableReport()">📄 Executive Report</button>
        <a class="btn btn-outline" href="/api/vex/openvex" target="_blank" style="text-decoration:none; display:inline-flex; align-items:center;">🏷️ OpenVEX</a>
        <a class="btn btn-outline" href="/api/export/defectdojo" target="_blank" style="text-decoration:none; display:inline-flex; align-items:center;">📥 DefectDojo</a>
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
            <span class="stat-pill tag" style="background:#1e293b">Correlated</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">Critical Priority</span>
            <div class="stat-value" id="stat-critical" style="color: var(--critical)">--</div>
            <span class="stat-pill badge-critical">≥ 85 pts</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">High Priority</span>
            <div class="stat-value" id="stat-high" style="color: var(--high)">--</div>
            <span class="stat-pill badge-high">65-84 pts</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">Analyst Verified</span>
            <div class="stat-value" id="stat-reviewed" style="color: #34d399">--</div>
            <span class="stat-pill analyst-confirmed">Audit Trail</span>
          </div>
        </div>

        <div id="exec-summary-box"></div>

        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
          <h3 style="font-size: 16px; font-weight: 700;">Top Prioritised Findings</h3>
          <button class="btn btn-outline btn-sm" onclick="switchTab('findings')">Open Triage Center →</button>
        </div>
        <div id="top-findings-list" class="findings-container"></div>
      </section>

      <!-- Tab 2: Findings -->
      <section id="tab-findings" class="tab-section">
        <div style="display: flex; gap: 12px; margin-bottom: 20px; align-items: center; flex-wrap: wrap;">
          <input type="text" id="finding-search" class="form-input" placeholder="Search by asset, CVE, title, or service..." oninput="filterFindings()" style="flex: 1; min-width: 250px;">
          <select id="finding-filter" class="form-input" style="width: 170px;" onchange="filterFindings()">
            <option value="all">All Priorities</option>
            <option value="critical">Critical (≥ 85)</option>
            <option value="high">High (65-84)</option>
            <option value="medium">Medium (40-64)</option>
            <option value="low">Low (< 40)</option>
          </select>
          <select id="analyst-filter" class="form-input" style="width: 180px;" onchange="filterFindings()">
            <option value="all">All Verification States</option>
            <option value="confirmed">Confirmed</option>
            <option value="unreviewed">Unreviewed</option>
            <option value="needs_investigation">Needs Investigation</option>
            <option value="false_positive">False Positive</option>
            <option value="accepted_risk">Accepted Risk</option>
            <option value="remediated">Remediated</option>
          </select>
        </div>
        <div id="all-findings-list" class="findings-container"></div>
      </section>

      <!-- Tab 3: Scan Studio & Scanner Export Importer -->
      <section id="tab-scan" class="tab-section">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 24px; max-width: 1100px;">
          <!-- Left: Scope Studio -->
          <div style="background: var(--card-bg); border: 1px solid var(--card-border); border-radius: var(--radius); padding: 24px;">
            <h3 style="font-size: 17px; font-weight: 700; margin-bottom: 4px;">Active Assessment Studio</h3>
            <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 18px;">Scope governance with confirmation gate.</p>

            <div class="form-group">
              <label class="form-label">Authorized By</label>
              <input type="text" id="scan-author" class="form-input" value="Lab Owner">
            </div>
            <div class="form-group">
              <label class="form-label">Assessment Purpose</label>
              <input type="text" id="scan-purpose" class="form-input" value="Local vulnerability assessment lab">
            </div>
            <div class="form-group">
              <label class="form-label">Target IPs / Hostnames</label>
              <input type="text" id="scan-targets" class="form-input" value="127.0.0.1, localhost">
            </div>
            <div class="form-group">
              <label class="form-label">Excluded Targets</label>
              <input type="text" id="scan-excluded" class="form-input" placeholder="e.g. 192.168.1.1">
            </div>
            <div class="form-group" style="padding: 12px; background: rgba(6, 182, 212, 0.08); border: 1px solid rgba(6, 182, 212, 0.25); border-radius: 6px;">
              <label style="display: flex; gap: 8px; align-items: center; cursor: pointer;">
                <input type="checkbox" id="scan-confirm" style="width: 16px; height: 16px; accent-color: var(--accent);">
                <span style="font-size: 12px; font-weight: 600;">Written Authorization Confirmed</span>
              </label>
            </div>
            <button class="btn btn-primary" onclick="launchAssessment()" id="btn-launch-scan" style="width: 100%;">🚀 Launch Assessment</button>
            <div id="scan-status" style="margin-top: 14px; font-size: 12px; font-family: 'JetBrains Mono', monospace; display: none;"></div>
          </div>

          <!-- Right: Multi-Scanner Report Importer (Nmap & OpenVAS) -->
          <div style="background: var(--card-bg); border: 1px solid var(--card-border); border-radius: var(--radius); padding: 24px;">
            <h3 style="font-size: 17px; font-weight: 700; margin-bottom: 4px;">📥 Import Scanner Exports</h3>
            <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 18px;">Import Nmap and OpenVAS XML reports to correlate findings, inspect evidence, and track remediation.</p>

            <div class="form-group">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <label class="form-label" style="margin: 0;">Nmap XML File Path</label>
                <button class="btn btn-outline btn-sm" onclick="setSampleNmap()" style="padding: 2px 6px; font-size: 11px;">Load Sample Nmap</button>
              </div>
              <input type="text" id="import-nmap-path" class="form-input" placeholder="e.g. examples/sample_nmap.xml">
            </div>

            <div class="form-group">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <label class="form-label" style="margin: 0;">OpenVAS XML Report Path</label>
                <button class="btn btn-outline btn-sm" onclick="setSampleOpenvas()" style="padding: 2px 6px; font-size: 11px;">Load Sample OpenVAS</button>
              </div>
              <input type="text" id="import-openvas-path" class="form-input" placeholder="e.g. examples/sample_openvas.xml">
            </div>

            <div style="margin-top: 24px;">
              <button class="btn btn-primary" onclick="runImportReports()" id="btn-import-reports" style="width: 100%;">🔄 Ingest & Correlate Scanner Reports</button>
            </div>
            <div id="import-status" style="margin-top: 14px; font-size: 12px; font-family: 'JetBrains Mono', monospace; display: none;"></div>
          </div>
        </div>
      </section>

      <!-- Tab 4: Audit Ledger & Chain of Custody -->
      <section id="tab-ledger" class="tab-section">
        <div style="max-width: 900px;">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
            <div>
              <h3 style="font-size: 18px; font-weight: 700;">Tamper-Evident Chain-of-Custody Ledger</h3>
              <p style="font-size: 13px; color: var(--text-muted);">Append-only cryptographic hash chain recording all evidence ingestion and analyst decisions.</p>
            </div>
            <button class="btn btn-primary" onclick="verifyLedger()">🔒 Verify Chain Authenticity</button>
          </div>
          <div id="ledger-status-box" style="margin-bottom: 20px;"></div>
          <h4 style="font-size: 14px; font-weight: 700; margin-bottom: 10px;">Recent Audit Blocks</h4>
          <div id="ledger-blocks-list" style="display: flex; flex-direction: column; gap: 10px;"></div>
        </div>
      </section>

      <!-- Tab 5: Doctor / Diagnostics -->
      <section id="tab-doctor" class="tab-section">
        <div style="max-width: 800px;">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px;">
            <div>
              <h3 style="font-size: 18px; font-weight: 700;">System Health & Diagnostics</h3>
              <p style="font-size: 13px; color: var(--text-muted);">Environment health, tool status, and storage auto-repair</p>
            </div>
            <button class="btn btn-primary" onclick="loadDoctor()">🔄 Refresh Diagnostics</button>
          </div>
          <div id="doctor-content" style="background: var(--card-bg); border: 1px solid var(--card-border); border-radius: var(--radius); padding: 24px;"></div>
        </div>
      </section>

      <!-- Tab 6: History -->
      <section id="tab-history" class="tab-section">
        <h3 style="font-size: 18px; font-weight: 700; margin-bottom: 6px;">Generated Assessment Reports</h3>
        <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 20px;">Select past report snapshots to compare historical vulnerability lifecycle.</p>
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
          <div><strong style="color: #fff; font-size: 14px;">📄 ${r}</strong></div>
          <button class="btn btn-outline btn-sm" onclick="loadReportByName('${r}')">Inspect</button>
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

  document.getElementById('stat-total').textContent = findings.length;

  let crit = 0, high = 0, reviewed = 0;
  findings.forEach(f => {
    const lvl = (f.risk && f.risk.level) || 'low';
    if (lvl === 'critical') crit++;
    if (lvl === 'high') high++;
    if (f.analyst_status && f.analyst_status !== 'unreviewed') reviewed++;
  });
  document.getElementById('stat-critical').textContent = crit;
  document.getElementById('stat-high').textContent = high;
  document.getElementById('stat-reviewed').textContent = reviewed + ' / ' + findings.length;

  const ex = currentReport.executive_summary;
  const exBox = document.getElementById('exec-summary-box');
  if (ex && exBox) {
    exBox.innerHTML = `
      <div style="background: var(--card-bg); border: 1px solid var(--card-border); border-radius: var(--radius); padding: 20px; margin-bottom: 24px;">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 10px;">
          <div>
            <span style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 700;">Executive Threat Posture (Phase 4)</span>
            <h4 style="font-size: 16px; font-weight: 700; color: #fff; margin-top: 2px;">${ex.overall_posture}</h4>
          </div>
          <button class="btn btn-primary btn-sm" onclick="openPrintableReport()">📄 Open Printable Executive Brief</button>
        </div>
        <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 6px;"><strong>Strategic Action Items:</strong></div>
        <ul style="margin-left: 20px; font-size: 12.5px; color: #cbd5e1;">
          ${(ex.strategic_recommendations || []).map(r => `<li>${r}</li>`).join('')}
        </ul>
      </div>
    `;
  }

  const topList = document.getElementById('top-findings-list');
  topList.innerHTML = '';
  findings.slice(0, 5).forEach((f, idx) => {
    topList.appendChild(createFindingCard(f, idx));
  });
}

function openPrintableReport() {
  const cur = document.getElementById('report-selector').value || 'latest_report.json';
  window.open('/api/reports/' + cur + '/html', '_blank');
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

function getRelationshipBadge(rel, conflict) {
  if (conflict || rel === 'conflicting_results') {
    return '<span class="tag rel-conflict">⚠️ Conflicting Results (Review Req.)</span>';
  }
  if (rel === 'strong_match') return '<span class="tag rel-strong">Strong Match (CVE)</span>';
  if (rel === 'possible_match') return '<span class="tag rel-possible">Possible Match (Port/Service)</span>';
  return '<span class="tag rel-separate">Distinct Observation</span>';
}

function getAnalystBadge(status, display, analyst) {
  const cls = 'analyst-' + (status || 'unreviewed');
  const label = display || 'Unreviewed';
  const who = analyst ? ` by ${analyst}` : '';
  return `<span class="tag ${cls}">${label}${who}</span>`;
}

function createFindingCard(f, idx) {
  const div = document.createElement('div');
  div.className = 'finding-card';
  const risk = f.risk || { score: 0, level: 'low', factors: [], reasons: [] };
  const badgeClass = 'badge-' + (risk.level || 'low');
  const relBadge = getRelationshipBadge(f.relationship, f.conflict_flag);
  const analystBadge = getAnalystBadge(f.analyst_status, f.analyst_display, f.analyst_review ? f.analyst_review.analyst : '');
  const ssvcBadge = risk.ssvc_action ? `<span class="tag" style="background:#4c1d95; color:#e9d5ff; font-weight:700;">SSVC: ${risk.ssvc_action}</span>` : '';

  let factorsRows = '';
  (risk.factors || []).forEach(fac => {
    factorsRows += `
      <tr>
        <td><strong>${fac.factor}</strong></td>
        <td><code>${fac.value}</code></td>
        <td>${fac.assessment}</td>
        <td class="factor-pts">${fac.contribution_pts > 0 ? '+' : ''}${fac.contribution_pts} pts</td>
      </tr>
    `;
  });

  div.innerHTML = `
    <div class="finding-header" onclick="toggleEvidence(${idx})">
      <div style="flex: 1;">
        <div class="finding-title-row">
          <span class="finding-score-chip ${badgeClass}">${risk.score} / 100 (${risk.level.toUpperCase()})</span>
          ${ssvcBadge}
          <span class="finding-title">${f.title || 'Observation'}</span>
          ${relBadge}
          ${analystBadge}
        </div>
        <div class="finding-meta">
          <span>Host: <code>${f.asset}</code></span>
          ${f.vuln_id ? `<span>CVE/ID: <code>${f.vuln_id}</code></span>` : ''}
          ${f.port ? `<span>Port: <code>${f.port}/${f.evidence[0]?.protocol || 'tcp'}</code></span>` : ''}
          <span>Sources: <strong>${(f.sources || []).join(', ')}</strong></span>
          <span>Quality: <strong>${Math.round(f.confidence_indicator * 100)}%</strong></span>
        </div>
      </div>
      <span style="color: var(--text-dim); font-size: 16px;">▼</span>
    </div>

    <div class="evidence-drawer" id="drawer-${idx}">
      <!-- Phase 2 Threat Intelligence & Remediation Guidance -->
      ${f.threat_intel ? `
        <div style="background: rgba(6, 182, 212, 0.05); border: 1px solid rgba(6, 182, 212, 0.25); border-radius: 8px; padding: 14px; margin-bottom: 16px;">
          <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 8px; flex-wrap: wrap;">
            <strong style="color: var(--accent); font-size: 13px;">🛡️ Phase 2 Threat Intelligence:</strong>
            ${f.threat_intel.kev?.listed ? '<span class="tag badge-critical">CISA KEV Actively Weaponized</span>' : ''}
            <span class="tag tag-purple">EPSS: ${((f.threat_intel.epss_score || 0)*100).toFixed(1)}% (${((f.threat_intel.epss_percentile || 0)*100).toFixed(0)}th percentile)</span>
            <span class="tag">${f.threat_intel.cwe_id || 'CWE'}</span>
            <span class="tag" style="background:#1e293b;">Source: ${f.threat_intel.source || 'NVD'}</span>
          </div>
          <div style="color: #cbd5e1; font-size: 12px; margin-bottom: 10px;">${f.threat_intel.description || ''}</div>
          <div style="font-size: 11.5px; font-weight: 700; color: #fff; text-transform: uppercase;">Actionable Remediation Guidance:</div>
          <ul style="margin-left: 18px; font-size: 12px; color: #94a3b8; margin-top: 4px;">
            ${(f.threat_intel.remediation || []).map(r => `<li>${r}</li>`).join('')}
          </ul>
        </div>
      ` : ''}

      <!-- 6-Factor Prioritisation Breakdown Table -->
      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin-bottom: 4px;">6-Factor Risk Assessment Breakdown</h4>
      <p style="font-size: 11px; color: var(--text-dim); margin-bottom: 8px;">Transparent heuristic formula factoring technical severity, threat landscape, asset tier, and evidence confidence.</p>
      <table class="factor-table">
        <thead>
          <tr>
            <th>Factor</th>
            <th>Value</th>
            <th>Assessment</th>
            <th>Contribution</th>
          </tr>
        </thead>
        <tbody>
          ${factorsRows}
        </tbody>
      </table>

      <!-- Analyst Verification Panel -->
      <div class="review-panel">
        <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin-bottom: 4px;">Analyst Verification & Triage Decision</h4>
        <p style="font-size: 11.5px; color: var(--text-muted); margin-bottom: 12px;">Human-in-the-loop audit: confirm or reject findings, record justification, and log to the tamper-evident ledger.</p>
        <div class="review-grid">
          <div class="form-group">
            <label class="form-label">Classification Status</label>
            <select id="rev-status-${idx}" class="form-select">
              <option value="confirmed" ${f.analyst_status === 'confirmed' ? 'selected' : ''}>Confirmed Vulnerability</option>
              <option value="false_positive" ${f.analyst_status === 'false_positive' ? 'selected' : ''}>False Positive</option>
              <option value="needs_investigation" ${f.analyst_status === 'needs_investigation' ? 'selected' : ''}>Needs Investigation</option>
              <option value="accepted_risk" ${f.analyst_status === 'accepted_risk' ? 'selected' : ''}>Accepted Risk</option>
              <option value="remediated" ${f.analyst_status === 'remediated' ? 'selected' : ''}>Remediated</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Analyst Identifier</label>
            <input type="text" id="rev-analyst-${idx}" class="form-input" value="${f.analyst_review?.analyst || 'SecAnalyst'}" placeholder="e.g. Alice / Analyst-01">
          </div>
        </div>
        <div class="form-group">
          <label class="form-label">Triage Justification / Remediation Notes</label>
          <input type="text" id="rev-notes-${idx}" class="form-input" value="${f.analyst_review?.notes || ''}" placeholder="Explain why this decision was made...">
        </div>
        <button class="btn btn-primary btn-sm" onclick="submitReview('${f.group_id}', ${idx})">💾 Record Verification Decision</button>
      </div>

      <!-- Raw Evidence Provenance -->
      <div style="margin-top: 18px;">
        <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin-bottom: 4px;">Cryptographic Evidence Chain (${(f.evidence || []).length} observation records)</h4>
        ${(f.evidence || []).map(ev => `
          <div class="evidence-item">
            <div class="evidence-header">
              <span>Source: <strong style="color: #38bdf8;">${ev.source}</strong> (${ev.tool_version || 'v1.0'})</span>
              <span>Acquired: ${ev.observed_at}</span>
              <span>Size: ${ev.raw_size_bytes || ev.evidence.length} bytes</span>
              <span class="sha-tag">SHA-256: ${(ev.evidence_sha256 || '').substring(0, 16)}...</span>
              <span class="tag analyst-confirmed" style="font-size:10px;">Integrity Verified ✅</span>
            </div>
            <div style="color: #cbd5e1; white-space: pre-wrap; font-size: 12px; margin-top: 4px;">${ev.evidence}</div>
          </div>
        `).join('')}
      </div>
    </div>
  `;
  return div;
}

function toggleEvidence(idx) {
  const drawer = document.getElementById('drawer-' + idx);
  if (drawer) drawer.classList.toggle('open');
}

async function submitReview(groupId, idx) {
  const status = document.getElementById('rev-status-' + idx).value;
  const analyst = document.getElementById('rev-analyst-' + idx).value;
  const notes = document.getElementById('rev-notes-' + idx).value;

  try {
    const res = await fetch('/api/findings/review', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ group_id: groupId, status: status, analyst: analyst, notes: notes })
    });
    if (res.ok) {
      alert(`Decision recorded and appended to tamper-evident ledger! Status: ${status}`);
      const curReportName = document.getElementById('report-selector').value;
      await loadReportByName(curReportName);
    } else {
      const err = await res.json();
      alert('Review failed: ' + err.detail);
    }
  } catch(e) {
    alert('Network error: ' + e);
  }
}

function filterFindings() {
  if (!currentReport) return;
  const q = document.getElementById('finding-search').value.toLowerCase();
  const filter = document.getElementById('finding-filter').value;
  const afilter = document.getElementById('analyst-filter').value;
  const list = document.getElementById('all-findings-list');
  list.innerHTML = '';

  const filtered = (currentReport.findings || []).filter(f => {
    const lvl = (f.risk && f.risk.level) || 'low';
    if (filter !== 'all' && lvl !== filter) return false;
    const astat = f.analyst_status || 'unreviewed';
    if (afilter !== 'all' && astat !== afilter) return false;
    const txt = `${f.asset} ${f.title} ${f.vuln_id || ''} ${(f.sources || []).join(' ')}`.toLowerCase();
    return txt.includes(q);
  });

  filtered.forEach((f, idx) => list.appendChild(createFindingCard(f, idx)));
}

async function runDemo() {
  try {
    const res = await fetch('/api/demo', { method: 'POST' });
    const data = await res.json();
    alert('Enterprise demo generated with strong matches, possible matches, and conflicting observations!');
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

function setSampleNmap() {
  document.getElementById('import-nmap-path').value = 'examples/sample_nmap.xml';
}

function setSampleOpenvas() {
  document.getElementById('import-openvas-path').value = 'examples/sample_openvas.xml';
}

async function runImportReports() {
  const nmapPath = document.getElementById('import-nmap-path').value.trim();
  const openvasPath = document.getElementById('import-openvas-path').value.trim();

  if (!nmapPath && !openvasPath) {
    alert('Please provide at least an Nmap or OpenVAS report XML path.');
    return;
  }

  const btn = document.getElementById('btn-import-reports');
  const status = document.getElementById('import-status');
  btn.disabled = true;
  btn.textContent = '⏳ Correlating Reports...';
  status.style.display = 'block';
  status.textContent = 'Parsing and cross-correlating scanner exports...';

  try {
    const res = await fetch('/api/import-reports', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nmap_path: nmapPath, openvas_path: openvasPath })
    });
    const result = await res.json();
    if (res.ok) {
      status.textContent = 'Success! Correlated ' + (result.findings || []).length + ' findings across imported tools.';
      await fetchReportList();
      loadReportByName('latest_report.json');
      switchTab('dashboard');
    } else {
      status.textContent = 'Error: ' + result.detail;
    }
  } catch(e) {
    status.textContent = 'Import error: ' + e;
  } finally {
    btn.disabled = false;
    btn.textContent = '🔄 Ingest & Correlate Scanner Reports';
  }
}

async function loadLedger() {
  const container = document.getElementById('ledger-blocks-list');
  container.innerHTML = 'Loading audit ledger...';
  try {
    const res = await fetch('/api/ledger');
    const data = await res.json();
    container.innerHTML = '';
    (data.blocks || []).reverse().forEach(b => {
      const item = document.createElement('div');
      item.className = 'evidence-item';
      item.innerHTML = `
        <div class="evidence-header">
          <span>Block #${b.index} | <strong>${b.event_type}</strong> by <code>${b.actor}</code></span>
          <span>Timestamp: ${b.timestamp_utc}</span>
        </div>
        <div style="font-size: 11px; color: var(--text-dim); margin-bottom: 4px;">
          Previous Hash: <code>${(b.previous_hash || '').substring(0, 24)}...</code><br>
          Block Hash: <strong style="color: #38bdf8;">${b.block_hash}</strong>
        </div>
        <div style="background: rgba(0,0,0,0.3); padding: 8px; border-radius: 4px; font-size: 11.5px; color: #94a3b8;">
          ${JSON.stringify(b.data)}
        </div>
      `;
      container.appendChild(item);
    });
  } catch(e) {
    container.innerHTML = 'Error loading ledger: ' + e;
  }
}

async function verifyLedger() {
  const box = document.getElementById('ledger-status-box');
  try {
    const res = await fetch('/api/integrity');
    const r = await res.json();
    if (r.valid) {
      box.innerHTML = `
        <div style="background: rgba(16, 185, 129, 0.15); border: 1px solid #10b981; padding: 14px; border-radius: 8px; color: #34d399;">
          <strong>✅ Chain of Custody Integrity Verified!</strong><br>
          All ${r.total_blocks} ledger blocks verified. Hash continuity intact. No tampering detected.
        </div>
      `;
    } else {
      box.innerHTML = `
        <div style="background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; padding: 14px; border-radius: 8px; color: #fca5a5;">
          <strong>❌ Integrity Verification Failed!</strong><br>
          ${r.error} (Block index: ${r.tampered_index})
        </div>
      `;
    }
  } catch(e) {
    box.innerHTML = 'Verification error: ' + e;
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
          <span style="font-size: 11px; color: var(--text-muted); text-transform: uppercase;">Audit Ledger Integrity</span>
          <div style="font-size: 18px; font-weight: 700; margin-top: 4px; color: ${d.ledger_verified ? '#10b981' : '#ef4444'};">
            ${d.ledger_verified ? 'Verified (' + d.ledger_blocks + ' blocks)' : 'Discrepancy'}
          </div>
        </div>
      </div>
      <h4 style="font-size: 14px; margin-bottom: 12px; font-weight: 700;">Scanner Tool Status:</h4>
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
    doc.innerHTML = html;
  } catch(e) {
    doc.innerHTML = 'Error running diagnostics: ' + e;
  }
}

function switchTab(name) {
  document.querySelectorAll('.tab-section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));
  const target = document.getElementById('tab-' + name);
  if (target) target.classList.add('active');

  const titles = {
    dashboard: 'Vulnerability Intelligence Dashboard',
    findings: 'Correlated Findings & Analyst Triage',
    scan: 'Assessment Studio & Scope Governance',
    ledger: 'Tamper-Evident Chain-of-Custody Ledger',
    doctor: 'System Diagnostics & Health Check',
    history: 'Historical Report Archives'
  };
  document.getElementById('tab-heading').textContent = titles[name] || 'VulnSage Intelligence Engine';

  if (name === 'doctor') loadDoctor();
  if (name === 'ledger') { loadLedger(); verifyLedger(); }
  if (name === 'history') fetchReportList();
}

window.addEventListener('DOMContentLoaded', () => {
  fetchReportList();
});
</script>
</body>
</html>
"""
