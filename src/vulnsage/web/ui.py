"""
VulnSage Intelligence Engine - Modern Enterprise Web UI
Hardened, Accessible, Human-Designed UI/UX with SVG Graphics & CSS Animations
"""

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VulnSage | Evidence-Driven Vulnerability Intelligence Platform</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #070b13;
      --bg-surface: #0e1524;
      --bg-surface-elevated: #141f36;
      --bg-glass: rgba(14, 21, 36, 0.75);
      --border: #1e2d4a;
      --border-light: rgba(255, 255, 255, 0.08);
      --border-focus: #06b6d4;
      
      --accent: #06b6d4;
      --accent-hover: #22d3ee;
      --accent-glow: rgba(6, 182, 212, 0.35);
      --accent-dim: rgba(6, 182, 212, 0.12);

      --purple: #8b5cf6;
      --purple-dim: rgba(139, 92, 246, 0.15);

      --critical: #f43f5e;
      --critical-bg: rgba(244, 63, 94, 0.14);
      --critical-border: rgba(244, 63, 94, 0.35);

      --high: #f97316;
      --high-bg: rgba(249, 115, 22, 0.14);
      --high-border: rgba(249, 115, 22, 0.35);

      --medium: #f59e0b;
      --medium-bg: rgba(245, 158, 11, 0.14);
      --medium-border: rgba(245, 158, 11, 0.35);

      --low: #10b981;
      --low-bg: rgba(16, 185, 129, 0.14);
      --low-border: rgba(16, 185, 129, 0.35);

      --text: #f8fafc;
      --text-muted: #94a3b8;
      --text-dim: #64748b;

      --radius-sm: 6px;
      --radius-md: 10px;
      --radius-lg: 16px;
      --radius-xl: 24px;
      
      --transition-fast: 0.15s cubic-bezier(0.4, 0, 0.2, 1);
      --transition-normal: 0.25s cubic-bezier(0.4, 0, 0.2, 1);
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    
    body {
      font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      overflow-x: hidden;
      background-image: 
        radial-gradient(circle at 15% 10%, rgba(6, 182, 212, 0.08) 0%, transparent 40%),
        radial-gradient(circle at 85% 85%, rgba(139, 92, 246, 0.07) 0%, transparent 45%);
    }

    /* Layout */
    .app-layout {
      display: flex;
      height: 100vh;
      width: 100vw;
      overflow: hidden;
    }

    /* Sidebar */
    .sidebar {
      width: 280px;
      background: rgba(11, 16, 29, 0.95);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      flex-shrink: 0;
      backdrop-filter: blur(20px);
      z-index: 20;
    }

    .brand-container {
      padding: 24px 22px;
      display: flex;
      align-items: center;
      gap: 14px;
      border-bottom: 1px solid var(--border);
    }

    .brand-logo-mark {
      width: 42px;
      height: 42px;
      border-radius: var(--radius-md);
      background: linear-gradient(135deg, #06b6d4 0%, #6366f1 100%);
      display: flex;
      align-items: center;
      justify-content: center;
      color: #fff;
      font-weight: 800;
      font-size: 20px;
      box-shadow: 0 0 20px rgba(6, 182, 212, 0.45);
      position: relative;
      overflow: hidden;
    }

    .brand-logo-mark::after {
      content: '';
      position: absolute;
      top: -50%;
      left: -50%;
      width: 200%;
      height: 200%;
      background: linear-gradient(60deg, transparent, rgba(255,255,255,0.25), transparent);
      transform: rotate(30deg);
      animation: logoSheen 6s infinite;
    }

    @keyframes logoSheen {
      0%, 80% { transform: translateX(-100%) rotate(30deg); }
      100% { transform: translateX(100%) rotate(30deg); }
    }

    .brand-text h1 {
      font-size: 18px;
      font-weight: 800;
      letter-spacing: -0.4px;
      background: linear-gradient(180deg, #ffffff 30%, #cbd5e1 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }

    .brand-text span {
      font-size: 11px;
      color: var(--accent);
      font-family: 'JetBrains Mono', monospace;
      font-weight: 700;
      letter-spacing: 0.8px;
    }

    .nav-menu {
      list-style: none;
      padding: 18px 14px;
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 4px;
      overflow-y: auto;
    }

    .nav-label {
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 1px;
      color: var(--text-dim);
      padding: 12px 14px 6px 14px;
    }

    .nav-item {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 11px 14px;
      border-radius: var(--radius-md);
      color: var(--text-muted);
      text-decoration: none;
      font-size: 13.5px;
      font-weight: 600;
      cursor: pointer;
      transition: all var(--transition-fast);
      position: relative;
    }

    .nav-item svg {
      width: 19px;
      height: 19px;
      stroke-width: 2;
      stroke: currentColor;
      fill: none;
      transition: transform var(--transition-fast);
    }

    .nav-item:hover {
      background: var(--bg-surface-elevated);
      color: var(--text);
    }

    .nav-item:hover svg {
      transform: scale(1.1);
    }

    .nav-item.active {
      background: var(--accent-dim);
      color: var(--accent);
      border: 1px solid rgba(6, 182, 212, 0.3);
      box-shadow: 0 0 15px rgba(6, 182, 212, 0.15);
    }

    .sidebar-footer {
      padding: 18px 20px;
      border-top: 1px solid var(--border);
      background: rgba(7, 11, 19, 0.6);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .status-badge-live {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 11.5px;
      color: var(--text-muted);
      font-weight: 600;
    }

    .pulse-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: #10b981;
      box-shadow: 0 0 10px #10b981;
      position: relative;
    }

    .pulse-dot::after {
      content: '';
      position: absolute;
      top: -2px; left: -2px;
      width: 12px; height: 12px;
      border-radius: 50%;
      border: 1px solid #10b981;
      animation: pulse 2s infinite ease-out;
    }

    @keyframes pulse {
      0% { transform: scale(0.9); opacity: 1; }
      100% { transform: scale(2.2); opacity: 0; }
    }

    /* Main Content */
    .main-wrapper {
      flex: 1;
      display: flex;
      flex-direction: column;
      overflow-y: auto;
      position: relative;
    }

    /* Top Navigation Bar */
    header.top-bar {
      padding: 16px 36px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: rgba(11, 16, 29, 0.8);
      backdrop-filter: blur(16px);
      position: sticky;
      top: 0;
      z-index: 10;
    }

    .header-info h2 {
      font-size: 20px;
      font-weight: 800;
      letter-spacing: -0.4px;
    }

    .header-info p {
      font-size: 12.5px;
      color: var(--text-muted);
      margin-top: 2px;
    }

    .header-controls {
      display: flex;
      gap: 10px;
      align-items: center;
    }

    /* Modern Buttons */
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 16px;
      border-radius: var(--radius-md);
      font-size: 13px;
      font-weight: 600;
      border: 1px solid transparent;
      cursor: pointer;
      transition: all var(--transition-fast);
      text-decoration: none;
      outline: none;
    }

    .btn svg {
      width: 16px;
      height: 16px;
      stroke-width: 2;
      stroke: currentColor;
      fill: none;
    }

    .btn-primary {
      background: linear-gradient(135deg, #06b6d4, #0284c7);
      color: #041018;
      font-weight: 700;
      box-shadow: 0 2px 10px rgba(6, 182, 212, 0.3);
    }

    .btn-primary:hover {
      background: linear-gradient(135deg, #22d3ee, #0ea5e9);
      box-shadow: 0 4px 16px rgba(6, 182, 212, 0.5);
      transform: translateY(-1px);
    }

    .btn-outline {
      background: var(--bg-surface);
      color: var(--text);
      border: 1px solid var(--border);
    }

    .btn-outline:hover {
      background: var(--bg-surface-elevated);
      border-color: var(--border-focus);
      color: #fff;
      transform: translateY(-1px);
    }

    .btn-sm {
      padding: 5px 12px;
      font-size: 12px;
      border-radius: var(--radius-sm);
    }

    /* Content Area */
    .content-container {
      padding: 32px 36px;
      flex: 1;
      max-width: 1400px;
      margin: 0 auto;
      width: 100%;
    }

    /* Tab Switcher System */
    .tab-view {
      display: none;
      animation: tabFadeIn 0.3s cubic-bezier(0.16, 1, 0.3, 1);
    }

    .tab-view.active {
      display: block;
    }

    @keyframes tabFadeIn {
      from { opacity: 0; transform: translateY(8px); }
      to { opacity: 1; transform: translateY(0); }
    }

    /* Hero Banner */
    .hero-banner {
      background: linear-gradient(135deg, rgba(14, 21, 36, 0.9) 0%, rgba(20, 31, 54, 0.7) 100%);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 26px 30px;
      margin-bottom: 28px;
      position: relative;
      overflow: hidden;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 20px;
      box-shadow: 0 8px 30px rgba(0,0,0,0.25);
    }

    .hero-banner::before {
      content: '';
      position: absolute;
      top: 0; left: 0; width: 4px; height: 100%;
      background: linear-gradient(180deg, var(--accent), var(--purple));
    }

    .hero-text h3 {
      font-size: 20px;
      font-weight: 800;
      margin-bottom: 6px;
      color: #fff;
    }

    .hero-text p {
      font-size: 13.5px;
      color: var(--text-muted);
      max-width: 650px;
      line-height: 1.6;
    }

    /* Stat Cards Grid */
    .stats-row {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 18px;
      margin-bottom: 28px;
    }

    .stat-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 22px;
      position: relative;
      transition: all var(--transition-normal);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
    }

    .stat-card:hover {
      border-color: rgba(6, 182, 212, 0.4);
      transform: translateY(-3px);
      box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.4);
    }

    .stat-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
    }

    .stat-label {
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.6px;
      color: var(--text-muted);
    }

    .stat-icon {
      width: 32px;
      height: 32px;
      border-radius: var(--radius-sm);
      display: flex;
      align-items: center;
      justify-content: center;
    }

    .stat-val {
      font-size: 32px;
      font-weight: 800;
      margin-top: 10px;
      font-family: 'JetBrains Mono', monospace;
    }

    .stat-sub {
      font-size: 12px;
      color: var(--text-dim);
      margin-top: 6px;
      display: flex;
      align-items: center;
      gap: 6px;
    }

    /* Interactive Visual Analytics Section */
    .analytics-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 24px;
      margin-bottom: 32px;
    }

    @media (max-width: 1024px) {
      .analytics-grid { grid-template-columns: 1fr; }
    }

    .glass-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 26px;
      box-shadow: 0 4px 20px rgba(0,0,0,0.2);
    }

    .card-title {
      font-size: 16px;
      font-weight: 700;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 6px;
    }

    .card-subtitle {
      font-size: 12px;
      color: var(--text-muted);
      margin-bottom: 20px;
    }

    /* Donut Chart Graphics */
    .chart-container {
      display: flex;
      align-items: center;
      justify-content: space-around;
      gap: 20px;
      min-height: 180px;
    }

    .donut-svg {
      width: 150px;
      height: 150px;
      transform: rotate(-90deg);
    }

    .donut-legend {
      display: flex;
      flex-direction: column;
      gap: 10px;
      flex: 1;
    }

    .legend-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12.5px;
      color: var(--text-muted);
    }

    .legend-left {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .legend-color {
      width: 10px;
      height: 10px;
      border-radius: 3px;
    }

    .legend-val {
      font-family: 'JetBrains Mono', monospace;
      font-weight: 700;
      color: var(--text);
    }

    /* Architecture Visual Flow Diagram */
    .pipeline-diagram {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 18px 10px;
      overflow-x: auto;
    }

    .pipe-node {
      background: var(--bg-surface-elevated);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 12px 14px;
      text-align: center;
      min-width: 120px;
      transition: all var(--transition-fast);
      position: relative;
    }

    .pipe-node:hover {
      border-color: var(--accent);
      transform: translateY(-2px);
      box-shadow: 0 4px 15px rgba(6, 182, 212, 0.25);
    }

    .pipe-node-title {
      font-size: 11px;
      font-weight: 700;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    .pipe-node-desc {
      font-size: 12px;
      font-weight: 700;
      color: #fff;
      margin-top: 4px;
    }

    .pipe-arrow {
      color: var(--accent);
      font-weight: 800;
      font-size: 16px;
      display: flex;
      align-items: center;
      animation: pulseArrow 1.5s infinite alternate ease-in-out;
    }

    @keyframes pulseArrow {
      from { transform: translateX(-2px); opacity: 0.6; }
      to { transform: translateX(2px); opacity: 1; }
    }

    /* Badges & Tags */
    .tag {
      font-size: 11.5px;
      font-weight: 700;
      padding: 4px 10px;
      border-radius: var(--radius-sm);
      display: inline-flex;
      align-items: center;
      gap: 5px;
      white-space: nowrap;
    }

    .badge-critical { background: var(--critical-bg); color: var(--critical); border: 1px solid var(--critical-border); }
    .badge-high { background: var(--high-bg); color: var(--high); border: 1px solid var(--high-border); }
    .badge-medium { background: var(--medium-bg); color: var(--medium); border: 1px solid var(--medium-border); }
    .badge-low { background: var(--low-bg); color: var(--low); border: 1px solid var(--low-border); }

    .tag-ssvc-act { background: #4c0519; color: #fecdd3; border: 1px solid #9f1239; font-weight: 800; }
    .tag-ssvc-attend { background: #451a03; color: #fed7aa; border: 1px solid #9a3412; font-weight: 800; }
    .tag-ssvc-track { background: #172554; color: #bfdbfe; border: 1px solid #1e40af; font-weight: 700; }

    .rel-strong { background: rgba(168, 85, 247, 0.18); color: #d8b4fe; border: 1px solid rgba(168, 85, 247, 0.4); }
    .rel-possible { background: rgba(245, 158, 11, 0.18); color: #fde047; border: 1px solid rgba(245, 158, 11, 0.4); }
    .rel-conflict { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.5); font-weight: 800; }
    .rel-separate { background: rgba(59, 130, 246, 0.18); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.4); }

    /* Findings List View */
    .findings-container {
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    .finding-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      transition: all var(--transition-fast);
      overflow: hidden;
    }

    .finding-card:hover {
      border-color: #3b5078;
      box-shadow: 0 4px 15px rgba(0,0,0,0.25);
    }

    .finding-header-btn {
      padding: 18px 22px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      cursor: pointer;
      user-select: none;
    }

    .finding-primary-info {
      flex: 1;
    }

    .finding-title-row {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }

    .finding-score-chip {
      padding: 4px 10px;
      border-radius: 6px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 13px;
      font-weight: 800;
    }

    .finding-title {
      font-size: 15.5px;
      font-weight: 700;
      color: #fff;
    }

    .finding-meta {
      display: flex;
      gap: 18px;
      font-size: 12.5px;
      color: var(--text-muted);
      align-items: center;
      flex-wrap: wrap;
    }

    .finding-meta code {
      font-family: 'JetBrains Mono', monospace;
      color: var(--accent);
      background: rgba(6, 182, 212, 0.1);
      padding: 1px 7px;
      border-radius: 4px;
    }

    .expand-chevron {
      color: var(--text-dim);
      transition: transform var(--transition-normal);
    }

    .finding-card.open .expand-chevron {
      transform: rotate(180deg);
      color: var(--accent);
    }

    /* Accordion Drawer */
    .finding-drawer {
      display: none;
      padding: 0 22px 22px 22px;
      border-top: 1px solid var(--border);
      background: rgba(9, 14, 25, 0.5);
      animation: drawerSlide 0.25s cubic-bezier(0.16, 1, 0.3, 1);
    }

    .finding-card.open .finding-drawer {
      display: block;
    }

    @keyframes drawerSlide {
      from { opacity: 0; transform: translateY(-8px); }
      to { opacity: 1; transform: translateY(0); }
    }

    /* 6-Factor Table */
    .factor-table {
      width: 100%;
      border-collapse: collapse;
      margin: 14px 0 20px 0;
      font-size: 12.5px;
    }

    .factor-table th {
      text-align: left;
      padding: 10px 14px;
      background: #080d17;
      border: 1px solid var(--border);
      color: var(--text-muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.6px;
    }

    .factor-table td {
      padding: 10px 14px;
      border: 1px solid var(--border);
      color: #e2e8f0;
      background: rgba(14, 21, 36, 0.6);
    }

    .factor-pts {
      font-family: 'JetBrains Mono', monospace;
      font-weight: 800;
      color: var(--accent);
    }

    /* Analyst Triage Panel */
    .triage-panel {
      background: var(--bg-surface-elevated);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 20px;
      margin-top: 16px;
    }

    .triage-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
      margin-top: 12px;
      margin-bottom: 14px;
    }

    /* Forms */
    .form-group {
      margin-bottom: 16px;
    }

    .form-label {
      display: block;
      font-size: 12px;
      font-weight: 700;
      margin-bottom: 6px;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    .form-input, .form-textarea, .form-select {
      width: 100%;
      background: #080d17;
      border: 1px solid var(--border);
      padding: 10px 14px;
      border-radius: var(--radius-sm);
      color: var(--text);
      font-size: 13px;
      font-family: 'Plus Jakarta Sans', sans-serif;
      outline: none;
      transition: border-color var(--transition-fast);
    }

    .form-input:focus, .form-textarea:focus, .form-select:focus {
      border-color: var(--accent);
      box-shadow: 0 0 10px rgba(6, 182, 212, 0.25);
    }

    /* Interactive Visual Hash Ledger Blocks */
    .ledger-block-node {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 18px;
      position: relative;
      margin-bottom: 14px;
      transition: all var(--transition-fast);
    }

    .ledger-block-node:hover {
      border-color: var(--accent);
      box-shadow: 0 4px 18px rgba(6, 182, 212, 0.2);
    }

    .ledger-block-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 10px;
    }

    .block-idx-badge {
      background: linear-gradient(135deg, rgba(6, 182, 212, 0.2), rgba(139, 92, 246, 0.2));
      border: 1px solid var(--accent);
      color: var(--accent);
      padding: 3px 9px;
      border-radius: 4px;
      font-family: 'JetBrains Mono', monospace;
      font-weight: 800;
      font-size: 12px;
    }

    /* Upload Dropzone */
    .upload-dropzone {
      border: 2px dashed var(--border);
      border-radius: var(--radius-md);
      padding: 24px 18px;
      text-align: center;
      background: rgba(8, 13, 23, 0.7);
      cursor: pointer;
      transition: all var(--transition-fast);
      margin-bottom: 14px;
    }

    .upload-dropzone:hover, .upload-dropzone.dragover {
      border-color: var(--accent);
      background: rgba(6, 182, 212, 0.08);
      box-shadow: 0 0 18px rgba(6, 182, 212, 0.18);
    }

    .upload-dropzone-title {
      font-size: 13.5px;
      font-weight: 700;
      color: #fff;
      margin-top: 8px;
    }

    .upload-dropzone-sub {
      font-size: 11.5px;
      color: var(--text-muted);
      margin-top: 4px;
    }

    /* Attack-Path Context Graph & Copilot & Remediation Diff */
    .context-graph-wrap {
      background: #070c16;
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 16px;
      overflow-x: auto;
      position: relative;
    }

    .chain-selector {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 14px;
    }

    .chain-pill {
      background: var(--bg-surface-elevated);
      border: 1px solid var(--border);
      color: var(--text-muted);
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      transition: all var(--transition-fast);
    }

    .chain-pill:hover { border-color: var(--accent); color: #fff; }
    .chain-pill.active {
      background: var(--accent-dim);
      border-color: var(--accent);
      color: var(--accent);
      box-shadow: 0 0 12px rgba(6, 182, 212, 0.25);
    }

    .attack-edge-line {
      stroke-dasharray: 6 4;
      animation: dashFlow 1.8s linear infinite;
    }

    @keyframes dashFlow {
      to { stroke-dashoffset: -20; }
    }

    .copilot-panel {
      background: rgba(139, 92, 246, 0.06);
      border: 1px solid rgba(139, 92, 246, 0.35);
      border-radius: var(--radius-md);
      padding: 16px;
      margin: 16px 0;
    }

    .copilot-cmd-box {
      background: #050911;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 10px 12px;
      margin-top: 8px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 12px;
      color: #38bdf8;
    }

    /* Toast Notification System */
    #toast-container {
      position: fixed;
      bottom: 24px;
      right: 28px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      z-index: 1000;
    }

    .toast {
      background: rgba(14, 21, 36, 0.95);
      border: 1px solid var(--border);
      backdrop-filter: blur(16px);
      border-radius: var(--radius-md);
      padding: 14px 20px;
      display: flex;
      align-items: center;
      gap: 12px;
      color: #fff;
      font-size: 13px;
      box-shadow: 0 8px 30px rgba(0, 0, 0, 0.5);
      animation: toastSlideIn 0.3s cubic-bezier(0.16, 1, 0.3, 1);
      min-width: 300px;
      max-width: 420px;
    }

    .toast-success { border-left: 4px solid #10b981; }
    .toast-error { border-left: 4px solid #f43f5e; }
    .toast-info { border-left: 4px solid var(--accent); }

    @keyframes toastSlideIn {
      from { transform: translateX(100%); opacity: 0; }
      to { transform: translateX(0); opacity: 1; }
    }
  </style>
</head>
<body>

<div class="app-layout">
  <!-- Sidebar -->
  <aside class="sidebar">
    <div class="brand-container">
      <div class="brand-logo-mark">V</div>
      <div class="brand-text">
        <h1>VulnSage</h1>
        <span>INTELLIGENCE ENGINE</span>
      </div>
    </div>

    <ul class="nav-menu">
      <span class="nav-label">Core Operations</span>
      <li>
        <div class="nav-item active" onclick="switchTab('dashboard')">
          <svg viewBox="0 0 24 24"><path d="M3 3v18h18"/><path d="M18 9l-5 5-4-4-3 3"/></svg>
          Dashboard
        </div>
      </li>
      <li>
        <div class="nav-item" onclick="switchTab('findings')">
          <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          Findings & Triage
        </div>
      </li>
      <li>
        <div class="nav-item" onclick="switchTab('studio')">
          <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polygon points="10 8 16 12 10 16 10 8"/></svg>
          Assessment & Importer
        </div>
      </li>
      <li>
        <div class="nav-item" onclick="switchTab('agents')">
          <svg viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>
          Red/Blue Agents Hub
        </div>
      </li>

      <span class="nav-label">Security & Audit</span>
      <li>
        <div class="nav-item" onclick="switchTab('ledger')">
          <svg viewBox="0 0 24 24"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>
          Evidence Ledger
        </div>
      </li>
      <li>
        <div class="nav-item" onclick="switchTab('research')">
          <svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
          Academic Benchmarks
        </div>
      </li>
      <li>
        <div class="nav-item" onclick="switchTab('doctor')">
          <svg viewBox="0 0 24 24"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
          System Diagnostics
        </div>
      </li>
    </ul>

    <div class="sidebar-footer">
      <div class="status-badge-live">
        <span class="pulse-dot"></span>
        <span>Engine Active (Port 8000)</span>
      </div>
      <div style="font-size: 11px; color: var(--text-dim); font-family: 'JetBrains Mono', monospace;">
        VulnSage v0.2.2 • RFC 8785
      </div>
    </div>
  </aside>

  <!-- Main Container -->
  <main class="main-wrapper">
    <header class="top-bar">
      <div class="header-info">
        <h2 id="page-title">Executive Threat Dashboard</h2>
        <p id="page-subtitle">Multi-scanner correlation, 6-factor risk prioritization, and cryptographic integrity</p>
      </div>

      <div class="header-controls">
        <select id="workspace-select" class="form-input" style="width: auto; padding: 6px 12px; font-size: 12px; border-color: rgba(6,182,212,0.45);" onchange="onWorkspaceChanged()" title="Switch App Workspace">
          <option value="default">App: Default Workspace</option>
        </select>
        <button class="btn btn-outline btn-sm" onclick="openNewWorkspaceModal()" title="Create New App Workspace">+ New App</button>
        <select id="report-select" class="form-input" style="width: auto; padding: 6px 12px; font-size: 12px;" onchange="onReportChanged()">
          <option value="latest_report.json">latest_report.json</option>
        </select>
        <button class="btn btn-outline" onclick="openPrintableReport()">
          <svg viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
          Executive PDF/HTML
        </button>
        <button class="btn btn-primary" onclick="switchTab('studio')">
          <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg>
          Scan / Upload
        </button>
      </div>
    </header>

    <div class="content-container">

      <!-- ================= TAB 1: DASHBOARD ================= -->
      <section id="view-dashboard" class="tab-view active">
        <!-- Hero Threat Posture Banner -->
        <div class="hero-banner">
          <div class="hero-text">
            <span style="font-size: 11px; text-transform: uppercase; color: var(--accent); font-weight: 800; letter-spacing: 0.8px;">Next-Gen Adaptive AI VAPT Brief &amp; Threat Posture</span>
            <h3 id="hero-posture-title">Analyzing Threat Landscape...</h3>
            <p id="hero-posture-desc">Ingesting multi-scanner observations across Nmap and OpenVAS with automated CVE, EPSS, and CISA KEV weaponization enrichment.</p>
            <div id="hero-ai-mitre-pills" style="display:flex; gap:6px; flex-wrap:wrap; margin-top:10px;"></div>
          </div>
          <div style="display: flex; gap: 10px; flex-shrink: 0;">
            <a href="/api/vex/openvex" target="_blank" class="btn btn-outline btn-sm">OpenVEX Feed</a>
            <a href="/api/export/defectdojo" target="_blank" class="btn btn-outline btn-sm">DefectDojo Export</a>
          </div>
        </div>

        <!-- 4 Metric Cards -->
        <div class="stats-row">
          <div class="stat-card">
            <div class="stat-header">
              <span class="stat-label">Total Correlated</span>
              <div class="stat-icon" style="background: rgba(6, 182, 212, 0.15); color: var(--accent);">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
              </div>
            </div>
            <div class="stat-val" id="stat-total-findings">--</div>
            <div class="stat-sub"><span>0% Cross-Scanner Masking</span></div>
          </div>

          <div class="stat-card">
            <div class="stat-header">
              <span class="stat-label">Critical Priority</span>
              <div class="stat-icon" style="background: var(--critical-bg); color: var(--critical);">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
              </div>
            </div>
            <div class="stat-val" id="stat-critical-count" style="color: var(--critical);">--</div>
            <div class="stat-sub"><span class="tag badge-critical" style="padding: 1px 6px;">SSVC: Act</span></div>
          </div>

          <div class="stat-card">
            <div class="stat-header">
              <span class="stat-label">High Priority</span>
              <div class="stat-icon" style="background: var(--high-bg); color: var(--high);">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/></svg>
              </div>
            </div>
            <div class="stat-val" id="stat-high-count" style="color: var(--high);">--</div>
            <div class="stat-sub"><span class="tag badge-high" style="padding: 1px 6px;">SSVC: Attend</span></div>
          </div>

          <div class="stat-card">
            <div class="stat-header">
              <span class="stat-label">Verified By Analyst</span>
              <div class="stat-icon" style="background: var(--low-bg); color: var(--low);">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
              </div>
            </div>
            <div class="stat-val" id="stat-reviewed-count" style="color: #34d399;">--</div>
            <div class="stat-sub"><span>Signed & Ledger-Anchored</span></div>
          </div>
        </div>

        <!-- Visual Analytics Grid: Donut & Pipeline Graphics -->
        <div class="analytics-grid">
          <!-- Card 1: Severity & SSVC Distribution Graphic -->
          <div class="glass-card">
            <h4 class="card-title">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 2a10 10 0 0 1 10 10"/></svg>
              Severity & SSVC Risk Distribution
            </h4>
            <p class="card-subtitle">Real-time breakdown of findings across 6-factor risk levels</p>
            
            <div class="chart-container">
              <!-- SVG Donut Chart -->
              <svg class="donut-svg" viewBox="0 0 36 36">
                <circle cx="18" cy="18" r="15.915" fill="transparent" stroke="#1e2d4a" stroke-width="3.5"></circle>
                <circle id="donut-crit" cx="18" cy="18" r="15.915" fill="transparent" stroke="#f43f5e" stroke-width="3.8" stroke-dasharray="0 100" stroke-dashoffset="0"></circle>
                <circle id="donut-high" cx="18" cy="18" r="15.915" fill="transparent" stroke="#f97316" stroke-width="3.8" stroke-dasharray="0 100" stroke-dashoffset="0"></circle>
                <circle id="donut-med" cx="18" cy="18" r="15.915" fill="transparent" stroke="#f59e0b" stroke-width="3.8" stroke-dasharray="0 100" stroke-dashoffset="0"></circle>
                <circle id="donut-low" cx="18" cy="18" r="15.915" fill="transparent" stroke="#10b981" stroke-width="3.8" stroke-dasharray="0 100" stroke-dashoffset="0"></circle>
              </svg>

              <!-- Donut Legend -->
              <div class="donut-legend">
                <div class="legend-item">
                  <div class="legend-left">
                    <span class="legend-color" style="background: var(--critical);"></span>
                    <span>Critical (≥ 85 pts)</span>
                  </div>
                  <span class="legend-val" id="legend-val-crit">0</span>
                </div>
                <div class="legend-item">
                  <div class="legend-left">
                    <span class="legend-color" style="background: var(--high);"></span>
                    <span>High (65 - 84 pts)</span>
                  </div>
                  <span class="legend-val" id="legend-val-high">0</span>
                </div>
                <div class="legend-item">
                  <div class="legend-left">
                    <span class="legend-color" style="background: var(--medium);"></span>
                    <span>Medium (40 - 64 pts)</span>
                  </div>
                  <span class="legend-val" id="legend-val-med">0</span>
                </div>
                <div class="legend-item">
                  <div class="legend-left">
                    <span class="legend-color" style="background: var(--low);"></span>
                    <span>Low (< 40 pts)</span>
                  </div>
                  <span class="legend-val" id="legend-val-low">0</span>
                </div>
              </div>
            </div>
          </div>

          <!-- Card 2: Multi-Scanner Architecture Pipeline Graphic -->
          <div class="glass-card">
            <h4 class="card-title">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--purple)" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
              Multi-Scanner Correlation Pipeline
            </h4>
            <p class="card-subtitle">Zero-masking ingest with RFC 8785 canonical hash integrity</p>
            
            <div class="pipeline-diagram">
              <div class="pipe-node">
                <div class="pipe-node-title">Scanners</div>
                <div class="pipe-node-desc">Nmap + OpenVAS</div>
              </div>
              <div class="pipe-arrow">➔</div>
              <div class="pipe-node">
                <div class="pipe-node-title">Correlation</div>
                <div class="pipe-node-desc">Multi-Signal ID</div>
              </div>
              <div class="pipe-arrow">➔</div>
              <div class="pipe-node">
                <div class="pipe-node-title">Enrichment</div>
                <div class="pipe-node-desc">EPSS & CISA KEV</div>
              </div>
              <div class="pipe-arrow">➔</div>
              <div class="pipe-node">
                <div class="pipe-node-title">Audit Ledger</div>
                <div class="pipe-node-desc">HMAC & Merkle</div>
              </div>
            </div>
            
            <div style="background: rgba(6, 182, 212, 0.06); border: 1px solid rgba(6, 182, 212, 0.2); border-radius: var(--radius-sm); padding: 12px; margin-top: 14px; font-size: 12px; color: var(--text-muted);">
              🛡️ <strong>Zero-Masking Guarantee:</strong> Discrepancies between scanners are flagged as <code>conflicting_results</code> or preserved as <code>distinct_observation</code>.
            </div>
          </div>
        </div>

        <!-- Attack-Path Chaining (Interactive Context Graph) & One-Click VEX / Remediation Diff -->
        <div class="glass-card" style="margin-bottom: 24px;">
          <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 12px; margin-bottom: 12px;">
            <div>
              <h4 class="card-title">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="var(--critical)" stroke-width="2"><circle cx="6" cy="12" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><line x1="8.7" y1="10.7" x2="15.3" y2="7.3"/><line x1="8.7" y1="13.3" x2="15.3" y2="16.7"/></svg>
                Attack-Path Chaining (Context Graph)
              </h4>
              <p class="card-subtitle" style="margin-bottom: 0;">Automatically links exposed ports, misconfigurations, and CVEs on each host into exploitable attack chains</p>
            </div>
            <span id="attack-chain-badge" class="tag badge-critical">0 Exploitable Chains</span>
          </div>

          <div class="chain-selector" id="attack-chain-selector"></div>
          <div class="context-graph-wrap" id="attack-context-graph">
            <div style="color: var(--text-dim); font-size: 12.5px; padding: 14px;">Analyzing correlated findings for multi-stage attack chains...</div>
          </div>
          <div id="attack-chain-narrative" style="margin-top: 12px; font-size: 12.5px; color: var(--text-muted);"></div>
        </div>

        <!-- One-Click OpenVEX & Remediation Diff Certificate -->
        <div class="glass-card" style="margin-bottom: 28px;">
          <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;">
            <div>
              <h4 class="card-title">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#10b981" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
                One-Click VEX &amp; Before/After Risk Reduction Diff
              </h4>
              <p class="card-subtitle" style="margin-bottom: 8px;">Resolved CVEs are automatically marked <code>"fixed"</code> in OpenVEX and attested in a ledger-backed certificate</p>
              <div id="remediation-diff-pills" style="display: flex; gap: 8px; flex-wrap: wrap;"></div>
            </div>
            <div style="display: flex; gap: 10px; flex-wrap: wrap;">
              <button class="btn btn-outline btn-sm" onclick="downloadOpenVex()">📥 Download OpenVEX (.json)</button>
              <button class="btn btn-primary btn-sm" onclick="openRemediationCertificate()">📜 View Risk Reduction Certificate</button>
            </div>
          </div>
        </div>

        <!-- Top Prioritized Findings List -->
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
          <h3 style="font-size: 17px; font-weight: 800;">Top Prioritised Security Findings</h3>
          <button class="btn btn-outline btn-sm" onclick="switchTab('findings')">Open Triage Center →</button>
        </div>
        <div id="top-findings-list" class="findings-container"></div>
      </section>


      <!-- ================= TAB 2: FINDINGS & TRIAGE ================= -->
      <section id="view-findings" class="tab-view">
        <div style="display: flex; gap: 12px; margin-bottom: 22px; align-items: center; flex-wrap: wrap;">
          <input type="text" id="filter-search" class="form-input" placeholder="🔍 Search findings by CVE, asset IP, service, or title..." oninput="filterFindings()" style="flex: 1; min-width: 260px;">
          
          <select id="filter-severity" class="form-input" style="width: 170px;" onchange="filterFindings()">
            <option value="all">All Priorities</option>
            <option value="critical">Critical (≥ 85)</option>
            <option value="high">High (65 - 84)</option>
            <option value="medium">Medium (40 - 64)</option>
            <option value="low">Low (< 40)</option>
          </select>

          <select id="filter-analyst" class="form-input" style="width: 180px;" onchange="filterFindings()">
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


      <!-- ================= TAB 3: ASSESSMENT & IMPORTER STUDIO ================= -->
      <section id="view-studio" class="tab-view">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 24px;">
          <!-- Left: Scope Assessment Studio -->
          <div class="glass-card">
            <h3 class="card-title">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polygon points="10 8 16 12 10 16 10 8"/></svg>
              Direct App / Website / Host Assessment
            </h3>
            <p class="card-subtitle">Runs Nmap discovery (if installed) + passive HTTP/HTTPS security headers &amp; TLS posture inspection</p>

            <div class="form-group">
              <label class="form-label">Authorized By</label>
              <input type="text" id="scan-author" class="form-input" placeholder="e.g. Security Lead / App Owner">
            </div>
            <div class="form-group">
              <label class="form-label">Assessment Purpose</label>
              <input type="text" id="scan-purpose" class="form-input" placeholder="e.g. Production / staging security posture audit">
            </div>
            <div class="form-group">
              <label class="form-label">Target Website URL / App / IP</label>
              <input type="text" id="scan-targets" class="form-input" placeholder="e.g. https://your-app.com or 192.168.1.10">
            </div>
            <div class="form-group">
              <label class="form-label">Excluded Hosts</label>
              <input type="text" id="scan-excluded" class="form-input" placeholder="e.g. 192.168.1.1 (optional)">
            </div>
            <div class="form-group" style="padding: 12px; background: rgba(6, 182, 212, 0.08); border: 1px solid rgba(6, 182, 212, 0.25); border-radius: var(--radius-sm);">
              <label style="display: flex; gap: 8px; align-items: center; cursor: pointer;">
                <input type="checkbox" id="scan-confirm" style="width: 16px; height: 16px; accent-color: var(--accent);">
                <span style="font-size: 12.5px; font-weight: 700; color: #fff;">Written Authorization Confirmed</span>
              </label>
            </div>
            <button class="btn btn-primary" onclick="launchAssessment()" id="btn-launch-scan" style="width: 100%;">
              🚀 Launch Conservative Assessment
            </button>
            <div id="scan-feedback" style="margin-top: 14px; font-size: 12px; font-family: 'JetBrains Mono', monospace; display: none;"></div>
            <div style="margin-top: 14px; padding: 10px 12px; background: rgba(139, 92, 246, 0.08); border: 1px solid rgba(139, 92, 246, 0.25); border-radius: var(--radius-sm); font-size: 11.5px; color: var(--text-muted); line-height: 1.5;">
              💡 <strong>Note for Web Apps:</strong> Direct mode checks live HTTP headers (CSP, HSTS, X-Frame-Options), TLS certificates, and Nmap ports safely without fuzzing. For deep DAST (SQLi/XSS), scan with <strong>OWASP ZAP / Burp / OpenVAS</strong> and upload the PDF/XML report on the right.
            </div>
          </div>

          <!-- Right: Upload PDF / Scanner Reports -->
          <div class="glass-card">
            <h3 class="card-title">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--purple)" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
              Upload PDF or Scanner Report
            </h3>
            <p class="card-subtitle">Upload a security PDF, Nmap XML, OpenVAS XML, ZAP/Nuclei JSON, or TXT report from your computer</p>

            <div class="upload-dropzone" id="upload-dropzone" onclick="document.getElementById('report-file-input').click()">
              <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" style="margin: 0 auto;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
              <div class="upload-dropzone-title" id="upload-file-label">Click to browse or drag &amp; drop a report or IaC manifest</div>
              <div class="upload-dropzone-sub">Supports <code>.pdf</code>, <code>.sarif</code>, <code>.nessus</code>, <code>.xml</code> (Nmap/OpenVAS/Burp), <code>.json</code> (Trivy/CycloneDX/ZAP/IAM), <code>Dockerfile</code>, <code>.yaml/.tf</code></div>
              <input type="file" id="report-file-input" accept=".pdf,.xml,.nessus,.sarif,.json,.jsonl,.yaml,.yml,.tf,.txt" style="display: none;" onchange="onUploadFileSelected(this)">
            </div>

            <div class="form-group">
              <label class="form-label">Target App / Host Name (Optional)</label>
              <input type="text" id="upload-target-asset" class="form-input" placeholder="e.g. myapp.example.com (auto-detected from PDF if blank)">
            </div>

            <button class="btn btn-primary" onclick="uploadReportFile()" id="btn-upload-report" style="width: 100%; margin-bottom: 14px;">
              📤 Upload, Parse &amp; Correlate Report
            </button>
            <div id="upload-feedback" style="margin-bottom: 16px; font-size: 12px; font-family: 'JetBrains Mono', monospace; display: none;"></div>

            <div style="border-top: 1px solid var(--border); padding-top: 16px; margin-top: 8px;">
              <div style="font-size: 11.5px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.6px; margin-bottom: 12px;">
                Or Cross-Correlate Local Server XML Paths
              </div>

              <div class="form-group">
                <label class="form-label">Nmap XML Export Path</label>
                <input type="text" id="import-nmap" class="form-input" placeholder="e.g. C:\scans\nmap_prod.xml">
              </div>

              <div class="form-group">
                <label class="form-label">OpenVAS XML Report Path</label>
                <input type="text" id="import-openvas" class="form-input" placeholder="e.g. C:\scans\openvas_prod.xml">
              </div>

              <button class="btn btn-outline" onclick="runReportImport()" id="btn-import-run" style="width: 100%;">
                🔄 Ingest &amp; Cross-Correlate Local XMLs
              </button>
              <div id="import-feedback" style="margin-top: 10px; font-size: 12px; font-family: 'JetBrains Mono', monospace; display: none;"></div>
            </div>
          </div>
        </div>
      </section>


      <!-- ================= TAB 4: EVIDENCE LEDGER ================= -->
      <section id="view-ledger" class="tab-view">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px;">
          <div>
            <h3 style="font-size: 19px; font-weight: 800;">Tamper-Evident Chain-of-Custody Ledger</h3>
            <p style="font-size: 13px; color: var(--text-muted); margin-top: 2px;">RFC 8785 canonical JSON hash-chain with HMAC signatures and Merkle tree root</p>
          </div>
          <div style="display: flex; gap: 10px;">
            <button class="btn btn-outline" onclick="anchorLedgerGit()">⚓ Anchor to Git Tag</button>
            <button class="btn btn-primary" onclick="verifyLedgerIntegrity()">🔒 Verify Chain Authenticity</button>
          </div>
        </div>

        <div id="ledger-verification-banner" style="margin-bottom: 20px;"></div>
        <div id="ledger-nodes-list"></div>
      </section>


      <!-- ================= TAB 5: ACADEMIC BENCHMARKS ================= -->
      <section id="view-research" class="tab-view">
        <div style="margin-bottom: 24px;">
          <h3 style="font-size: 19px; font-weight: 800;">Academic Research Evaluation Suite (E1 – E5)</h3>
          <p style="font-size: 13px; color: var(--text-muted); margin-top: 2px;">Peer-review reproducibility suite: Masking benchmarks, prospective studies, sensitivity, and red-team attacks.</p>
        </div>

        <div class="analytics-grid">
          <!-- E1 Masking Benchmark -->
          <div class="glass-card">
            <h4 class="card-title">🔬 E1: Cross-Scanner Masking Rate Benchmark</h4>
            <p class="card-subtitle">Zero masking verified on genuine vulnerabilities vs. legacy deduplication</p>
            <div id="e1-results-content">Loading E1 evaluation metrics...</div>
          </div>

          <!-- E3 Weight Sensitivity -->
          <div class="glass-card">
            <h4 class="card-title">⚖️ E3: Weight Sensitivity & Rank Stability</h4>
            <p class="card-subtitle">Rank stability (Kendall's Tau) under ±20% weight perturbation</p>
            <div id="e3-results-content">Loading E3 sensitivity metrics...</div>
          </div>
        </div>

        <!-- E4 Integrity Red-Team -->
        <div class="glass-card" style="margin-top: 20px;">
          <h4 class="card-title">⚔️ E4: Cryptographic Ledger Red-Team Defense</h4>
          <p class="card-subtitle">Adversarial tamper simulation: block edits, deletions, and full chain rewrites</p>
          <div id="e4-results-content">Loading E4 attack defense records...</div>
        </div>
      </section>


      <!-- ================= TAB 6: DIAGNOSTICS & DOCTOR ================= -->
      <section id="view-doctor" class="tab-view">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px;">
          <div>
            <h3 style="font-size: 19px; font-weight: 800;">System Health & Diagnostics</h3>
            <p style="font-size: 13px; color: var(--text-muted);">Runtime environment, security tools, and storage auto-repair status</p>
          </div>
          <div style="display:flex; gap:10px;">
            <button class="btn btn-outline" onclick="resetRuntimeDataUI()" style="border-color:rgba(244,63,94,0.4); color:#fda4af;">🗑️ Clear Runtime Data</button>
            <button class="btn btn-primary" onclick="loadDiagnostics()">🔄 Refresh Diagnostics</button>
          </div>
        </div>
        <div id="doctor-telemetry-content"></div>
      </section>


      <!-- ================= TAB 7: RED / BLUE AGENTS HUB ================= -->
      <section id="view-agents" class="tab-view">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:22px;">
          <div>
            <h3 style="font-size:19px; font-weight:800;">Unified Red &amp; Blue Team Agent Orchestration Hub</h3>
            <p style="font-size:13px; color:var(--text-muted); margin-top:2px;">Connect offensive discovery/AppSec tools (Red) with correlation, EPSS/LEV threat intel, CI/CD policy gates, and Ed25519 audit logging (Blue)</p>
          </div>
          <div style="display:flex; gap:10px;">
            <button class="btn btn-outline btn-sm" onclick="syncLiveIntel()">🌐 Sync Live CISA KEV</button>
            <button class="btn btn-outline btn-sm" onclick="evaluatePolicyGateUI()">🚦 Evaluate CI/CD Policy Gate</button>
          </div>
        </div>

        <div class="analytics-grid" style="margin-bottom:22px;">
          <!-- Run Unified Pipeline Card -->
          <div class="glass-card">
            <h4 class="card-title">🤖 Run End-to-End Red → Blue Agent Pipeline</h4>
            <p class="card-subtitle">Executes authorized surface discovery, correlation, attack-path chaining, threat intel, CI/CD gate, and Ed25519 custody signing</p>
            <div class="form-group">
              <label class="form-label">Target App URL / Host</label>
              <input type="text" id="agent-target" class="form-input" placeholder="e.g. https://your-app.com">
            </div>
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:14px;">
              <div>
                <label class="form-label">Gate Max Score</label>
                <input type="number" id="agent-max-score" class="form-input" value="85">
              </div>
              <div style="display:flex; flex-direction:column; justify-content:flex-end; gap:8px;">
                <label style="display:flex; gap:8px; align-items:center; font-size:12px; cursor:pointer;">
                  <input type="checkbox" id="agent-sync-kev" style="accent-color:var(--accent);"> Sync Live CISA KEV
                </label>
                <label style="display:flex; gap:8px; align-items:center; font-size:12px; cursor:pointer;">
                  <input type="checkbox" id="agent-fail-kev" style="accent-color:var(--accent);"> Fail Gate on KEV
                </label>
              </div>
            </div>
            <div class="form-group">
              <label class="form-label">SOAR / ChatOps Webhook URL (Optional)</label>
              <input type="text" id="agent-webhook" class="form-input" placeholder="e.g. https://hooks.slack.com/services/... (optional)">
            </div>
            <div class="form-group" style="padding:10px 12px; background:rgba(6,182,212,0.08); border:1px solid rgba(6,182,212,0.25); border-radius:6px;">
              <label style="display:flex; gap:8px; align-items:center; cursor:pointer;">
                <input type="checkbox" id="agent-confirm" style="width:16px; height:16px; accent-color:var(--accent);">
                <span style="font-size:12.5px; font-weight:700; color:#fff;">Written Scope Authorization Confirmed</span>
              </label>
            </div>
            <button class="btn btn-primary" id="btn-run-agents" onclick="runAgentPipelineUI()" style="width:100%;">⚡ Execute Unified Agent Pipeline</button>
          </div>

          <!-- Pipeline Execution Trace / CI Gate Result -->
          <div class="glass-card">
            <h4 class="card-title">📊 Agent Execution Trace &amp; CI/CD Policy Gate</h4>
            <p class="card-subtitle">Real-time step-by-step handoff from Red discovery agents to Blue governance agents</p>
            <div id="agent-trace-output" style="font-size:12.5px; color:var(--text-muted);">
              Click <strong>Evaluate CI/CD Policy Gate</strong> or execute the pipeline to view live agent handoffs and release-gate status.
            </div>
          </div>
        </div>

        <!-- Continuous VAPT, SIEM/SOAR & Enterprise Auth Grid -->
        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(310px, 1fr)); gap:18px; margin-bottom:24px;">
          <!-- Continuous Schedule -->
          <div class="glass-card">
            <h4 class="card-title">🔁 Continuous Assessment Schedules</h4>
            <p class="card-subtitle">Eliminate point-in-time gaps with ongoing workspace posture validation</p>
            <div style="display:flex; gap:8px; margin-bottom:10px;">
              <input type="text" id="sched-target" class="form-input" placeholder="http://127.0.0.1:8000" style="flex:1;">
              <input type="number" id="sched-interval" class="form-input" value="60" style="width:80px;" title="Interval (mins)">
            </div>
            <button class="btn btn-outline btn-sm" onclick="createScheduleUI()" style="width:100%; margin-bottom:10px;">+ Add Continuous Schedule</button>
            <div id="schedules-list" style="font-size:12px; color:var(--text-muted);"></div>
          </div>

          <!-- SIEM / SOAR Export & Dispatch -->
          <div class="glass-card">
            <h4 class="card-title">📡 SIEM &amp; SOAR Integration Bus</h4>
            <p class="card-subtitle">Feed correlated alerts &amp; ATT&amp;CK mappings to Splunk, Elastic, Wazuh, or Slack/Teams</p>
            <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;">
              <a href="/api/export/siem/ecs" target="_blank" class="btn btn-outline btn-sm">Elastic / Wazuh ECS JSON</a>
              <a href="/api/export/siem/cef" target="_blank" class="btn btn-outline btn-sm">Splunk / ArcSight CEF</a>
            </div>
            <button class="btn btn-primary btn-sm" onclick="dispatchSoarUI()" style="width:100%;">🚀 Dispatch Urgent Findings to SOAR Webhook</button>
          </div>

          <!-- Enterprise RBAC / API Keys -->
          <div class="glass-card">
            <h4 class="card-title">🔐 Enterprise RBAC &amp; API Keys</h4>
            <p class="card-subtitle" id="auth-status-label">Checking authentication mode...</p>
            <div style="display:flex; gap:8px; margin-bottom:10px;">
              <input type="text" id="apikey-label" class="form-input" placeholder="Key label (e.g. GitHub CI)" style="flex:1;">
              <select id="apikey-role" class="form-select" style="width:110px;">
                <option value="analyst">Analyst</option>
                <option value="admin">Admin</option>
                <option value="viewer">Viewer</option>
              </select>
            </div>
            <button class="btn btn-outline btn-sm" onclick="createApiKeyUI()" style="width:100%; margin-bottom:8px;">🔑 Generate RBAC API Key</button>
            <div id="apikey-output" style="font-size:11.5px; color:var(--accent); font-family:'JetBrains Mono',monospace;"></div>
          </div>
        </div>

        <h4 style="font-size:15px; font-weight:800; color:#fff; margin-bottom:12px;">Connected Red &amp; Blue Agents Registry</h4>
        <div id="agents-registry-grid" style="display:grid; grid-template-columns:repeat(auto-fit, minmax(310px, 1fr)); gap:14px;"></div>
      </section>

    </div>
  </main>
</div>

<!-- New App Workspace Modal -->
<div id="new-workspace-modal" style="display:none; position:fixed; inset:0; background:rgba(3,7,15,0.78); backdrop-filter:blur(8px); z-index:999; align-items:center; justify-content:center;">
  <div class="glass-card" style="width:440px; max-width:92vw; border-color:var(--accent);">
    <h3 class="card-title">Create New App Workspace</h3>
    <p class="card-subtitle">Isolate scans, attack chains, and remediation history per application</p>
    <div class="form-group">
      <label class="form-label">App / Project Name</label>
      <input type="text" id="new-ws-name" class="form-input" placeholder="e.g. Ecommerce Web App">
    </div>
    <div class="form-group">
      <label class="form-label">Primary URL / Host (Optional)</label>
      <input type="text" id="new-ws-url" class="form-input" placeholder="e.g. https://shop.example.com">
    </div>
    <div class="form-group">
      <label class="form-label">Asset Criticality</label>
      <select id="new-ws-crit" class="form-select">
        <option value="critical">Critical (Production / Customer Data)</option>
        <option value="high" selected>High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
    </div>
    <div style="display:flex; gap:10px; justify-content:flex-end;">
      <button class="btn btn-outline btn-sm" onclick="closeNewWorkspaceModal()">Cancel</button>
      <button class="btn btn-primary btn-sm" onclick="createNewWorkspace()">Create Workspace</button>
    </div>
  </div>
</div>

<!-- Toast Container -->
<div id="toast-container"></div>

<script>
let currentReportData = null;
let currentWorkspaceId = 'default';

async function initWorkspaces() {
  try {
    const res = await fetch('/api/workspaces');
    const data = await res.json();
    const sel = document.getElementById('workspace-select');
    if (!sel) return;
    const prevVal = currentWorkspaceId || sel.value || 'default';
    sel.innerHTML = '';
    (data.workspaces || []).forEach(ws => {
      const opt = document.createElement('option');
      opt.value = ws.id;
      const countTxt = ws.latest_findings != null ? ` (${ws.latest_findings})` : '';
      opt.textContent = `App: ${ws.name}${countTxt}`;
      sel.appendChild(opt);
    });
    sel.value = [...sel.options].some(o => o.value === prevVal) ? prevVal : 'default';
    currentWorkspaceId = sel.value;
  } catch (e) {
    console.error('Failed to load workspaces', e);
  }
}

async function onWorkspaceChanged() {
  const sel = document.getElementById('workspace-select');
  currentWorkspaceId = sel.value || 'default';
  await loadWorkspaceLatest(currentWorkspaceId);
}

async function loadWorkspaceLatest(workspaceId) {
  try {
    const res = await fetch('/api/workspaces/' + encodeURIComponent(workspaceId) + '/latest');
    currentReportData = await res.json();
    const targetFile = workspaceId === 'default' ? 'latest_report.json' : `ws_${workspaceId}_latest.json`;
    const rSel = document.getElementById('report-select');
    if (rSel && [...rSel.options].some(o => o.value === targetFile)) {
      rSel.value = targetFile;
    }
    renderDashboard();
    renderFindingsList();
    if (currentReportData.empty) {
      document.getElementById('hero-posture-title').textContent = `Workspace Ready: ${currentReportData.workspace_name || workspaceId}`;
      document.getElementById('hero-posture-desc').textContent = 'No scans recorded in this app workspace yet. Go to Assessment & Importer to scan a URL or upload a PDF/XML report.';
    }
  } catch (e) {
    showToast('Failed to load workspace: ' + e, 'error');
  }
}

function openNewWorkspaceModal() {
  const m = document.getElementById('new-workspace-modal');
  if (m) m.style.display = 'flex';
}

function closeNewWorkspaceModal() {
  const m = document.getElementById('new-workspace-modal');
  if (m) m.style.display = 'none';
}

async function createNewWorkspace() {
  const name = document.getElementById('new-ws-name').value.trim();
  const targetUrl = document.getElementById('new-ws-url').value.trim();
  const criticality = document.getElementById('new-ws-crit').value;
  if (!name) {
    showToast('Enter an application name.', 'error');
    return;
  }
  try {
    const res = await fetch('/api/workspaces', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': getCsrfToken()
      },
      body: JSON.stringify({ name: name, target_url: targetUrl, criticality: criticality })
    });
    const data = await res.json();
    if (res.ok) {
      closeNewWorkspaceModal();
      document.getElementById('new-ws-name').value = '';
      currentWorkspaceId = data.workspace.id;
      if (targetUrl) {
        document.getElementById('scan-targets').value = targetUrl;
        document.getElementById('upload-target-asset').value = targetUrl;
      }
      await initWorkspaces();
      document.getElementById('workspace-select').value = currentWorkspaceId;
      await loadWorkspaceLatest(currentWorkspaceId);
      showToast(`Created app workspace: ${data.workspace.name}`, 'success');
    } else {
      showToast(data.detail || 'Failed to create workspace', 'error');
    }
  } catch (e) {
    showToast('Error creating workspace: ' + e, 'error');
  }
}

// CSRF Utility Helper
function getCsrfToken() {
  const match = document.cookie.match(new RegExp('(^| )vulnsage_csrf=([^;]+)'));
  return match ? match[2] : '';
}

// Toast Notification System
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `
    <span style="font-size: 16px;">${type === 'success' ? '✅' : type === 'error' ? '❌' : 'ℹ️'}</span>
    <span style="flex: 1;">${message}</span>
  `;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(100%)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// Navigation Tab Switcher
function switchTab(tabId) {
  document.querySelectorAll('.tab-view').forEach(v => v.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));

  const view = document.getElementById('view-' + tabId);
  if (view) view.classList.add('active');

  const navs = document.querySelectorAll('.nav-item');
  const titles = {
    dashboard: ['Executive Threat Dashboard', 'Multi-scanner correlation, 6-factor risk prioritization, and cryptographic integrity'],
    findings: ['Findings & Analyst Triage Center', 'Human-in-the-loop verification, remediation guidance, and signed decisions'],
    studio: ['Assessment & Importer Studio', 'Authorized conservative scanning and Nmap/OpenVAS report ingestion'],
    ledger: ['Tamper-Evident Chain-of-Custody Ledger', 'RFC 8785 canonical hash chain with HMAC signatures and Git anchoring'],
    research: ['Academic Research Evaluation Suite', 'Masking benchmark comparisons, sensitivity analysis, and red-team attacks'],
    doctor: ['System Health Diagnostics & Doctor', 'Tool installation diagnostics, environment integrity, and auto-repair'],
    agents: ['Red & Blue Team Agent Orchestration Hub', 'Unified pipeline connecting offensive scanners with Blue Team intelligence, CI/CD gates, and Ed25519 custody']
  };

  if (titles[tabId]) {
    document.getElementById('page-title').textContent = titles[tabId][0];
    document.getElementById('page-subtitle').textContent = titles[tabId][1];
  }

  // Highlight matching sidebar item
  document.querySelectorAll('.nav-item').forEach(item => {
    const oc = item.getAttribute('onclick') || '';
    if (oc.includes("'" + tabId + "'")) {
      item.classList.add('active');
    }
  });

  // Tab-specific trigger loads
  if (tabId === 'ledger') { loadLedger(); verifyLedgerIntegrity(); }
  if (tabId === 'research') { loadResearchBenchmarks(); }
  if (tabId === 'doctor') { loadDiagnostics(); }
  if (tabId === 'agents') { loadAgentsRegistry(); }
}

// Report Loading
async function initReports() {
  try {
    const res = await fetch('/api/reports');
    const data = await res.json();
    const sel = document.getElementById('report-select');
    sel.innerHTML = '';
    (data.reports || []).forEach(r => {
      const opt = document.createElement('option');
      opt.value = r;
      opt.textContent = r;
      sel.appendChild(opt);
    });

    if (data.reports && data.reports.length > 0) {
      loadReport(data.reports[0]);
    } else {
      const emptyOpt = document.createElement('option');
      emptyOpt.value = 'latest_report.json';
      emptyOpt.textContent = 'No reports yet';
      sel.appendChild(emptyOpt);
      await loadWorkspaceLatest(currentWorkspaceId);
    }
  } catch(e) {
    showToast('Failed to load assessment reports: ' + e, 'error');
  }
}

async function loadReport(filename) {
  try {
    const res = await fetch('/api/reports/' + filename);
    currentReportData = await res.json();
    document.getElementById('report-select').value = filename;
    renderDashboard();
    renderFindingsList();
  } catch(e) {
    showToast('Failed to fetch report ' + filename, 'error');
  }
}

function onReportChanged() {
  const sel = document.getElementById('report-select').value;
  loadReport(sel);
}

function openPrintableReport() {
  const sel = document.getElementById('report-select').value || 'latest_report.json';
  window.open('/api/reports/' + sel + '/html', '_blank');
}

// Render Dashboard View
function renderDashboard() {
  if (!currentReportData) return;
  const findings = currentReportData.findings || [];

  document.getElementById('stat-total-findings').textContent = findings.length;

  let crit = 0, high = 0, med = 0, low = 0, reviewed = 0;
  findings.forEach(f => {
    const lvl = (f.risk && f.risk.level) || 'low';
    if (lvl === 'critical') crit++;
    else if (lvl === 'high') high++;
    else if (lvl === 'medium') med++;
    else low++;

    if (f.analyst_status && f.analyst_status !== 'unreviewed') reviewed++;
  });

  document.getElementById('stat-critical-count').textContent = crit;
  document.getElementById('stat-high-count').textContent = high;
  document.getElementById('stat-reviewed-count').textContent = `${reviewed} / ${findings.length}`;

  // Update Donut Chart
  const total = findings.length || 1;
  const critPct = (crit / total) * 100;
  const highPct = (high / total) * 100;
  const medPct = (med / total) * 100;
  const lowPct = (low / total) * 100;

  document.getElementById('donut-crit').setAttribute('stroke-dasharray', `${critPct} 100`);
  document.getElementById('donut-high').setAttribute('stroke-dasharray', `${highPct} 100`);
  document.getElementById('donut-high').setAttribute('stroke-dashoffset', `-${critPct}`);
  document.getElementById('donut-med').setAttribute('stroke-dasharray', `${medPct} 100`);
  document.getElementById('donut-med').setAttribute('stroke-dashoffset', `-${critPct + highPct}`);
  document.getElementById('donut-low').setAttribute('stroke-dasharray', `${lowPct} 100`);
  document.getElementById('donut-low').setAttribute('stroke-dashoffset', `-${critPct + highPct + medPct}`);

  document.getElementById('legend-val-crit').textContent = crit;
  document.getElementById('legend-val-high').textContent = high;
  document.getElementById('legend-val-med').textContent = med;
  document.getElementById('legend-val-low').textContent = low;

  // Executive Summary + AI Behavioral VAPT Brief
  const ex = currentReportData.executive_summary;
  const aiBrief = currentReportData.ai_vapt_brief;
  if (ex) {
    document.getElementById('hero-posture-title').textContent = ex.overall_posture || 'Post-Assessment Review';
  }
  const descEl = document.getElementById('hero-posture-desc');
  if (aiBrief && aiBrief.narrative) {
    descEl.textContent = aiBrief.narrative;
  } else if (ex && ex.strategic_recommendations && ex.strategic_recommendations[0]) {
    descEl.textContent = ex.strategic_recommendations[0];
  }
  const mitreBox = document.getElementById('hero-ai-mitre-pills');
  if (mitreBox) {
    const techs = (aiBrief && aiBrief.mitre_techniques) || [];
    mitreBox.innerHTML = techs.slice(0, 6).map(t =>
      `<span class="tag" style="background:rgba(139,92,246,0.16); color:#ddd6fe; border:1px solid rgba(139,92,246,0.35); font-size:10.5px;">ATT&amp;CK ${escapeHtml(t.technique_id)} • ${escapeHtml(t.tactic)}</span>`
    ).join('');
  }

  // Render Attack-Path Chaining Context Graph & Remediation Diff
  renderAttackPathsSection();
  renderRemediationSection();

  // Top Findings
  const topList = document.getElementById('top-findings-list');
  topList.innerHTML = '';
  if (findings.length === 0) {
    topList.innerHTML = `
      <div class="glass-card" style="text-align:center; padding:28px;">
        <h4 style="color:#fff; margin-bottom:6px;">Clean Workspace — Ready for Real-World Data</h4>
        <p style="font-size:13px; color:var(--text-muted); margin-bottom:14px;">
          No test or scan data is loaded. Upload a real PDF, SARIF, Trivy, Burp, Nessus, Nmap, OpenVAS, or Cloud IaC report, or scan your target URL directly.
        </p>
        <button class="btn btn-primary btn-sm" onclick="switchTab('studio')">+ Add Real Target / Upload Report</button>
      </div>
    `;
  } else {
    findings.slice(0, 5).forEach((f, idx) => {
      topList.appendChild(buildFindingCard(f, idx));
    });
  }
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderAttackPathsSection() {
  const chains = (currentReportData && currentReportData.attack_paths) || [];
  const badge = document.getElementById('attack-chain-badge');
  const selector = document.getElementById('attack-chain-selector');
  const graphBox = document.getElementById('attack-context-graph');
  const narrative = document.getElementById('attack-chain-narrative');

  badge.textContent = `${chains.length} Exploitable Chain${chains.length === 1 ? '' : 's'}`;
  selector.innerHTML = '';

  if (chains.length === 0) {
    graphBox.innerHTML = '<div style="color:var(--text-dim); font-size:12.5px; padding:14px;">No multi-stage attack chains detected in the current report.</div>';
    narrative.textContent = '';
    return;
  }

  chains.forEach((ch, i) => {
    const pill = document.createElement('button');
    pill.className = 'chain-pill' + (i === 0 ? ' active' : '');
    pill.textContent = `${ch.asset} • ${ch.chain_score}/100 (${ch.chain_severity.toUpperCase()})`;
    pill.onclick = () => selectAttackChain(i);
    selector.appendChild(pill);
  });

  selectAttackChain(0);
}

function selectAttackChain(index) {
  const chains = (currentReportData && currentReportData.attack_paths) || [];
  const ch = chains[index];
  if (!ch) return;

  document.querySelectorAll('#attack-chain-selector .chain-pill').forEach((p, i) => {
    p.classList.toggle('active', i === index);
  });

  const graphBox = document.getElementById('attack-context-graph');
  const narrative = document.getElementById('attack-chain-narrative');

  const stageOrder = ['entry_surface', 'weakness', 'exploit', 'impact'];
  const stageTitles = {
    entry_surface: '1. ENTRY SURFACE',
    weakness: '2. WEAKNESS / CONFIG',
    exploit: '3. EXPLOIT / CVE',
    impact: '4. ASSET IMPACT'
  };
  const stageColors = {
    entry_surface: '#06b6d4',
    weakness: '#f59e0b',
    exploit: '#f43f5e',
    impact: '#8b5cf6'
  };

  const activeStages = stageOrder.filter(st => ch.nodes.some(n => n.stage === st));
  const colWidth = 240;
  const svgW = Math.max(760, activeStages.length * colWidth + 40);

  const nodesByStage = {};
  activeStages.forEach(st => {
    nodesByStage[st] = ch.nodes.filter(n => n.stage === st);
  });
  const maxRows = Math.max(...activeStages.map(st => nodesByStage[st].length), 1);
  const svgH = Math.max(210, maxRows * 86 + 70);

  const coords = {};
  let svgParts = [];

  activeStages.forEach((st, colIdx) => {
    const x = 30 + colIdx * colWidth;
    svgParts.push(`<text x="${x}" y="24" fill="#94a3b8" font-size="10.5" font-weight="700" font-family="Plus Jakarta Sans, sans-serif">${stageTitles[st]}</text>`);
    nodesByStage[st].forEach((node, rowIdx) => {
      const y = 44 + rowIdx * 82;
      coords[node.id] = { x: x, y: y, cx: x + 95, cy: y + 30 };
    });
  });

  // Edges first
  (ch.edges || []).forEach(ed => {
    const a = coords[ed.from];
    const b = coords[ed.to];
    if (!a || !b) return;
    const x1 = a.x + 190;
    const y1 = a.cy;
    const x2 = b.x;
    const y2 = b.cy;
    const mx = (x1 + x2) / 2;
    svgParts.push(`
      <path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="rgba(6, 182, 212, 0.55)" stroke-width="2" class="attack-edge-line"/>
      <circle cx="${x2}" cy="${y2}" r="3.5" fill="#06b6d4"/>
    `);
  });

  // Nodes
  ch.nodes.forEach(node => {
    const c = coords[node.id];
    if (!c) return;
    const col = stageColors[node.stage] || '#06b6d4';
    const sub = node.vuln_id ? node.vuln_id : (node.port ? `Port ${node.port}` : `${node.score} pts`);
    svgParts.push(`
      <g style="cursor:pointer;" onclick="focusChainNode('${escapeHtml(node.vuln_id || node.full_title)}')">
        <rect x="${c.x}" y="${c.y}" width="190" height="60" rx="8" fill="#111a2e" stroke="${col}" stroke-width="1.6"/>
        <rect x="${c.x}" y="${c.y}" width="5" height="60" rx="2" fill="${col}"/>
        <text x="${c.x + 14}" y="${c.y + 24}" fill="#f8fafc" font-size="11.5" font-weight="700" font-family="Plus Jakarta Sans, sans-serif">${escapeHtml(node.label.slice(0, 24))}</text>
        <text x="${c.x + 14}" y="${c.y + 44}" fill="${col}" font-size="10.5" font-weight="600" font-family="JetBrains Mono, monospace">${escapeHtml(sub)} • ${node.score} pts</text>
      </g>
    `);
  });

  graphBox.innerHTML = `<svg width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}">${svgParts.join('')}</svg>`;
  narrative.innerHTML = `<strong style="color:#fff;">Attack Chain Story:</strong> ${escapeHtml(ch.narrative)} <span style="color:var(--text-dim);">(Click any node to filter it in Triage Center)</span>`;
}

function focusChainNode(query) {
  if (!query) return;
  switchTab('findings');
  const inp = document.getElementById('filter-search');
  if (inp) {
    inp.value = query;
    filterFindings();
  }
}

function renderRemediationSection() {
  const pills = document.getElementById('remediation-diff-pills');
  if (!pills || !currentReportData) return;
  const cert = currentReportData.remediation_certificate || {};
  const sum = currentReportData.summary || {};

  pills.innerHTML = `
    <span class="tag" style="background:rgba(59,130,246,0.16); color:#93c5fd; border:1px solid rgba(59,130,246,0.4);">New: ${sum.new ?? 0}</span>
    <span class="tag" style="background:rgba(245,158,11,0.16); color:#fde047; border:1px solid rgba(245,158,11,0.4);">Persistent: ${sum.persistent ?? 0}</span>
    <span class="tag badge-low">Resolved / VEX Fixed: ${cert.resolved_count ?? sum.resolved ?? 0}</span>
    <span class="tag" style="background:rgba(6,182,212,0.15); color:var(--accent); border:1px solid rgba(6,182,212,0.4);">Risk Reduction: ${cert.risk_reduction_pct ?? 0}%</span>
    <span class="tag" style="background:#080d17; color:#cbd5e1; border:1px solid var(--border); font-family:'JetBrains Mono',monospace;">Cert: ${escapeHtml(cert.certificate_id || 'PENDING')}</span>
  `;
}

function downloadOpenVex() {
  const sel = document.getElementById('report-select').value || 'latest_report.json';
  window.location.href = `/api/vex/openvex?filename=${encodeURIComponent(sel)}&download=1`;
}

function openRemediationCertificate() {
  const sel = document.getElementById('report-select').value || 'latest_report.json';
  window.open(`/api/remediation/certificate/html?filename=${encodeURIComponent(sel)}`, '_blank');
}

async function copyCopilotCmd(encodedCmd) {
  const cmd = decodeURIComponent(encodedCmd);
  try {
    await navigator.clipboard.writeText(cmd);
    showToast('Verification command copied to clipboard!', 'success');
  } catch (e) {
    showToast('Copy command manually: ' + cmd, 'info');
  }
}

// Build Finding Card HTML Element
function buildFindingCard(f, idx) {
  const card = document.createElement('div');
  card.className = 'finding-card';
  card.id = `finding-card-${idx}`;

  const risk = f.risk || { score: 0, level: 'low', factors: [] };
  const badgeClass = 'badge-' + (risk.level || 'low');
  
  // SSVC Tag
  let ssvcTag = '';
  if (risk.ssvc_action === 'Act') ssvcTag = '<span class="tag tag-ssvc-act">SSVC: Act</span>';
  else if (risk.ssvc_action === 'Attend') ssvcTag = '<span class="tag tag-ssvc-attend">SSVC: Attend</span>';
  else if (risk.ssvc_action) ssvcTag = `<span class="tag tag-ssvc-track">SSVC: ${risk.ssvc_action}</span>`;

  // Relationship Tag
  let relTag = '';
  if (f.conflict_flag || f.relationship === 'conflicting_results') {
    relTag = '<span class="tag rel-conflict">⚠️ Conflicting Results</span>';
  } else if (f.relationship === 'strong_match') {
    relTag = '<span class="tag rel-strong">Strong Match (CVE)</span>';
  } else if (f.relationship === 'possible_match') {
    relTag = '<span class="tag rel-possible">Possible Match</span>';
  } else {
    relTag = '<span class="tag rel-separate">Distinct Observation</span>';
  }

  // Analyst & MITRE ATT&CK Badges
  const aStatus = f.analyst_status || 'unreviewed';
  const aBadge = `<span class="tag" style="background:#1e293b; color:#94a3b8; border:1px solid #334155;">${f.analyst_display || 'Unreviewed'}</span>`;
  const mitreList = f.mitre_attack || [];
  const mitreBadge = mitreList.length > 0
    ? `<span class="tag" style="background:rgba(139,92,246,0.16); color:#ddd6fe; border:1px solid rgba(139,92,246,0.35);">ATT&amp;CK ${escapeHtml(mitreList[0].technique_id)}</span>`
    : '';

  // Factor Rows
  let factorRows = '';
  (risk.factors || []).forEach(fac => {
    factorRows += `
      <tr>
        <td><strong>${fac.factor}</strong></td>
        <td><code>${fac.value}</code></td>
        <td>${fac.assessment}</td>
        <td class="factor-pts">${fac.contribution_pts > 0 ? '+' : ''}${fac.contribution_pts} pts</td>
      </tr>
    `;
  });

  card.innerHTML = `
    <div class="finding-header-btn" onclick="toggleCard(${idx})">
      <div class="finding-primary-info">
        <div class="finding-title-row">
          <span class="finding-score-chip ${badgeClass}">${risk.score} / 100 (${risk.level.toUpperCase()})</span>
          ${ssvcTag}
          <span class="finding-title">${f.title || 'Security Finding'}</span>
          ${relTag}
          ${mitreBadge}
          ${aBadge}
        </div>
        <div class="finding-meta">
          <span>Target: <code>${f.asset}</code></span>
          ${f.vuln_id ? `<span>CVE: <code>${f.vuln_id}</code></span>` : ''}
          ${f.port ? `<span>Port: <code>${f.port}/${f.evidence[0]?.protocol || 'tcp'}</code></span>` : ''}
          <span>Sources: <strong>${(f.sources || []).join(', ')}</strong></span>
          <span>Quality: <strong>${Math.round(f.confidence_indicator * 100)}%</strong></span>
        </div>
      </div>
      <div class="expand-chevron">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"/></svg>
      </div>
    </div>

    <div class="finding-drawer">
      ${f.threat_intel ? `
        <div style="background: rgba(6, 182, 212, 0.05); border: 1px solid rgba(6, 182, 212, 0.25); border-radius: 8px; padding: 14px; margin-top: 14px; margin-bottom: 16px;">
          <div style="display: flex; gap: 8px; align-items: center; margin-bottom: 8px; flex-wrap: wrap;">
            <strong style="color: var(--accent); font-size: 13px;">🛡️ Threat Intelligence Intelligence (NVD / EPSS / KEV):</strong>
            ${f.threat_intel.kev?.listed ? '<span class="tag badge-critical">CISA KEV Actively Weaponized</span>' : ''}
            <span class="tag" style="background:#4c1d95; color:#e9d5ff;">EPSS: ${((f.threat_intel.epss_score || 0)*100).toFixed(1)}% (${((f.threat_intel.epss_percentile || 0)*100).toFixed(0)}th percentile)</span>
            <span class="tag">${f.threat_intel.cwe_id || 'CWE'}</span>
          </div>
          <div style="color: #cbd5e1; font-size: 12.5px; margin-bottom: 10px;">${f.threat_intel.description || ''}</div>
          <div style="font-size: 11.5px; font-weight: 700; color: #fff; text-transform: uppercase;">Remediation Actions:</div>
          <ul style="margin-left: 20px; font-size: 12px; color: #94a3b8; margin-top: 4px;">
            ${(f.threat_intel.remediation || []).map(r => `<li>${r}</li>`).join('')}
          </ul>
        </div>
      ` : ''}

      <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin-top: 14px; margin-bottom: 4px;">6-Factor Explainable Scoring Model</h4>
      <table class="factor-table">
        <thead>
          <tr>
            <th>Factor</th>
            <th>Observed Value</th>
            <th>Intelligence Assessment</th>
            <th>Score Contribution</th>
          </tr>
        </thead>
        <tbody>
          ${factorRows}
        </tbody>
      </table>

      <!-- Conflict Resolution & Verification Copilot -->
      ${f.verification_copilot ? `
        <div class="copilot-panel">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:6px;">
            <strong style="color:#c4b5fd; font-size:13px;">🤖 Conflict Resolution &amp; Verification Copilot</strong>
            <span class="tag" style="background:rgba(139,92,246,0.2); color:#ddd6fe; border:1px solid rgba(139,92,246,0.4);">
              ${escapeHtml((f.verification_copilot.mode || 'verification').replace(/_/g, ' ').toUpperCase())}
            </span>
          </div>
          <div style="font-size:12px; color:#cbd5e1; margin-bottom:10px;">${escapeHtml(f.verification_copilot.priority_reason)}</div>
          ${(f.verification_copilot.conflicting_observations || []).length > 1 ? `
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:10px;">
              ${f.verification_copilot.conflicting_observations.map(c => `
                <div style="background:#080d17; border:1px solid var(--border); border-radius:6px; padding:9px; font-size:11.5px;">
                  <strong style="color:var(--accent);">${escapeHtml(c.source)}</strong> (CVSS ${c.cvss})
                  <div style="color:#e2e8f0; margin-top:2px;">${escapeHtml(c.title)}</div>
                </div>
              `).join('')}
            </div>
          ` : ''}
          ${(f.verification_copilot.commands || []).map(cmdObj => `
            <div style="margin-top:8px;">
              <div style="font-size:11px; font-weight:700; color:#94a3b8;">${escapeHtml(cmdObj.label)}</div>
              <div class="copilot-cmd-box">
                <code style="overflow-x:auto;">${escapeHtml(cmdObj.command)}</code>
                <button class="btn btn-outline btn-sm" onclick="copyCopilotCmd('${encodeURIComponent(cmdObj.command)}')">Copy</button>
              </div>
              <div style="font-size:11px; color:var(--text-dim); margin-top:4px;">
                <span style="color:#fca5a5;">If Vulnerable:</span> ${escapeHtml(cmdObj.expected_if_true)} &nbsp;|&nbsp;
                <span style="color:#6ee7b7;">If Safe:</span> ${escapeHtml(cmdObj.expected_if_false)}
              </div>
            </div>
          `).join('')}
        </div>
      ` : ''}

      <!-- Analyst Triage Panel -->
      <div class="triage-panel">
        <h4 style="font-size: 13px; font-weight: 700; color: #fff;">Analyst Verification & Decision</h4>
        <div class="triage-grid">
          <div class="form-group" style="margin: 0;">
            <label class="form-label">Triage Status</label>
            <select id="triage-status-${idx}" class="form-select">
              <option value="confirmed" ${aStatus === 'confirmed' ? 'selected' : ''}>Confirmed Vulnerability</option>
              <option value="false_positive" ${aStatus === 'false_positive' ? 'selected' : ''}>False Positive</option>
              <option value="needs_investigation" ${aStatus === 'needs_investigation' ? 'selected' : ''}>Needs Investigation</option>
              <option value="accepted_risk" ${aStatus === 'accepted_risk' ? 'selected' : ''}>Accepted Risk</option>
              <option value="remediated" ${aStatus === 'remediated' ? 'selected' : ''}>Remediated</option>
            </select>
          </div>
          <div class="form-group" style="margin: 0;">
            <label class="form-label">Analyst Identifier</label>
            <input type="text" id="triage-analyst-${idx}" class="form-input" value="${f.analyst_review?.analyst || 'SecAnalyst'}" placeholder="e.g. Alice">
          </div>
        </div>
        <div class="form-group">
          <label class="form-label">Remediation Justification Notes</label>
          <input type="text" id="triage-notes-${idx}" class="form-input" value="${f.analyst_review?.notes || ''}" placeholder="Explain the rationale for this status update...">
        </div>
        <button class="btn btn-primary btn-sm" onclick="saveTriageReview('${f.group_id}', ${idx})">
          💾 Sign & Record Decision to Audit Ledger
        </button>
      </div>

      <!-- Raw Evidence Section -->
      <div style="margin-top: 18px;">
        <h4 style="font-size: 13px; font-weight: 700; color: #fff; margin-bottom: 8px;">Cryptographic Observation Evidence (${(f.evidence || []).length} items)</h4>
        ${(f.evidence || []).map(ev => `
          <div style="background: #080d17; border: 1px solid var(--border); border-radius: 6px; padding: 12px; margin-bottom: 8px; font-family: 'JetBrains Mono', monospace; font-size: 11.5px;">
            <div style="display: flex; justify-content: space-between; color: var(--text-dim); margin-bottom: 6px; flex-wrap: wrap; gap: 6px;">
              <span>Source: <strong style="color: var(--accent);">${ev.source}</strong> (${ev.tool_version || 'v1.0'})</span>
              <span>Observed: ${ev.observed_at}</span>
              <span style="color: #a855f7;">SHA-256: ${(ev.evidence_sha256 || '').substring(0, 16)}...</span>
            </div>
            <div style="color: #cbd5e1; white-space: pre-wrap;">${ev.evidence}</div>
          </div>
        `).join('')}
      </div>
    </div>
  `;
  return card;
}

function toggleCard(idx) {
  const card = document.getElementById(`finding-card-${idx}`);
  if (card) card.classList.toggle('open');
}

// Render All Findings
function renderFindingsList() {
  if (!currentReportData) return;
  const list = document.getElementById('all-findings-list');
  list.innerHTML = '';
  const items = currentReportData.findings || [];
  if (items.length === 0) {
    list.innerHTML = `
      <div class="glass-card" style="text-align:center; padding:28px;">
        <h4 style="color:#fff; margin-bottom:6px;">No Findings Yet in This Workspace</h4>
        <p style="font-size:13px; color:var(--text-muted); margin-bottom:14px;">Run a scan or upload a real report in Assessment &amp; Importer to start triaging findings.</p>
        <button class="btn btn-primary btn-sm" onclick="switchTab('studio')">Go to Assessment &amp; Importer</button>
      </div>
    `;
    return;
  }
  items.forEach((f, idx) => {
    list.appendChild(buildFindingCard(f, idx));
  });
}

function filterFindings() {
  if (!currentReportData) return;
  const q = document.getElementById('filter-search').value.toLowerCase();
  const sev = document.getElementById('filter-severity').value;
  const ast = document.getElementById('filter-analyst').value;

  const list = document.getElementById('all-findings-list');
  list.innerHTML = '';

  const filtered = (currentReportData.findings || []).filter(f => {
    const lvl = (f.risk && f.risk.level) || 'low';
    if (sev !== 'all' && lvl !== sev) return false;
    const astat = f.analyst_status || 'unreviewed';
    if (ast !== 'all' && astat !== ast) return false;

    const haystack = `${f.asset} ${f.title} ${f.vuln_id || ''} ${(f.sources || []).join(' ')}`.toLowerCase();
    return haystack.includes(q);
  });

  filtered.forEach((f, idx) => {
    list.appendChild(buildFindingCard(f, idx));
  });
}

// Save Triage Review
async function saveTriageReview(groupId, idx) {
  const status = document.getElementById(`triage-status-${idx}`).value;
  const analyst = document.getElementById(`triage-analyst-${idx}`).value;
  const notes = document.getElementById(`triage-notes-${idx}`).value;

  try {
    const res = await fetch('/api/findings/review', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': getCsrfToken()
      },
      body: JSON.stringify({ group_id: groupId, status: status, analyst: analyst, notes: notes })
    });

    if (res.ok) {
      showToast(`Decision recorded: ${status}`, 'success');
      const cur = document.getElementById('report-select').value;
      await loadReport(cur);
    } else {
      const err = await res.json();
      showToast('Error recording review: ' + err.detail, 'error');
    }
  } catch(e) {
    showToast('Network error saving review: ' + e, 'error');
  }
}

// Quick Demo Trigger
async function triggerQuickDemo() {
  showToast('Generating enterprise demo report...', 'info');
  try {
    const res = await fetch('/api/demo', {
      method: 'POST',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) {
      showToast('Enterprise demo generated with zero masking!', 'success');
      await initReports();
      loadReport('vulnsage_demo_report.json');
    }
  } catch(e) {
    showToast('Demo execution failed: ' + e, 'error');
  }
}

// Assessment Launch
async function launchAssessment() {
  const confirmed = document.getElementById('scan-confirm').checked;
  if (!confirmed) {
    showToast('Written authorization confirmation is required!', 'error');
    return;
  }

  const targets = document.getElementById('scan-targets').value.split(',').map(s => s.trim()).filter(Boolean);
  if (targets.length === 0) {
    showToast('Please enter at least one target URL, hostname, or IP.', 'error');
    return;
  }
  const excluded = document.getElementById('scan-excluded').value.split(',').map(s => s.trim()).filter(Boolean);
  const author = document.getElementById('scan-author').value.trim() || 'Security Analyst';
  const purpose = document.getElementById('scan-purpose').value.trim() || 'Authorized security assessment';

  const btn = document.getElementById('btn-launch-scan');
  const fb = document.getElementById('scan-feedback');
  btn.disabled = true;
  btn.textContent = '⏳ Executing Assessment...';
  fb.style.display = 'block';
  fb.style.color = 'var(--accent)';
  fb.textContent = `Probing ${targets.length} targets under authorization...`;

  try {
    const res = await fetch('/api/assess', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': getCsrfToken()
      },
      body: JSON.stringify({
        authorised_by: author,
        purpose: purpose,
        targets: targets,
        excluded_targets: excluded,
        confirmed: true,
        workspace_id: currentWorkspaceId
      })
    });
    const result = await res.json();
    if (res.ok) {
      fb.style.color = '#34d399';
      fb.textContent = `Assessment complete: ${result.summary.findings} findings discovered and correlated!`;
      showToast('Assessment complete!', 'success');
      await initWorkspaces();
      await initReports();
      loadReport(result.report_filename || 'latest_report.json');
      switchTab('dashboard');
    } else {
      fb.style.color = '#f43f5e';
      fb.textContent = 'Error: ' + result.detail;
    }
  } catch(e) {
    fb.style.color = '#f43f5e';
    fb.textContent = 'Network error: ' + e;
  } finally {
    btn.disabled = false;
    btn.textContent = '🚀 Launch Conservative Assessment';
  }
}

let selectedUploadFile = null;

function onUploadFileSelected(input) {
  if (input.files && input.files.length > 0) {
    selectedUploadFile = input.files[0];
    document.getElementById('upload-file-label').textContent = `Selected: ${selectedUploadFile.name} (${Math.round(selectedUploadFile.size / 1024)} KB)`;
  }
}

function initUploadDropzone() {
  const dz = document.getElementById('upload-dropzone');
  if (!dz) return;
  dz.addEventListener('dragover', (e) => {
    e.preventDefault();
    dz.classList.add('dragover');
  });
  dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
  dz.addEventListener('drop', (e) => {
    e.preventDefault();
    dz.classList.remove('dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      selectedUploadFile = e.dataTransfer.files[0];
      document.getElementById('upload-file-label').textContent = `Selected: ${selectedUploadFile.name} (${Math.round(selectedUploadFile.size / 1024)} KB)`;
    }
  });
}

async function uploadReportFile() {
  const fileInput = document.getElementById('report-file-input');
  const file = selectedUploadFile || (fileInput.files && fileInput.files[0]);
  if (!file) {
    showToast('Please choose or drop a PDF, XML, JSON, or TXT report first.', 'error');
    return;
  }

  const targetAsset = document.getElementById('upload-target-asset').value.trim();
  const btn = document.getElementById('btn-upload-report');
  const fb = document.getElementById('upload-feedback');

  btn.disabled = true;
  btn.textContent = '⏳ Parsing & Correlating Upload...';
  fb.style.display = 'block';
  fb.style.color = 'var(--accent)';
  fb.textContent = `Uploading ${file.name}, extracting findings, and enriching threat intel...`;

  const formData = new FormData();
  formData.append('file', file);
  formData.append('target_asset', targetAsset);
  formData.append('workspace_id', currentWorkspaceId);

  try {
    const res = await fetch('/api/upload-report', {
      method: 'POST',
      headers: { 'X-CSRF-Token': getCsrfToken() },
      body: formData
    });
    const result = await res.json();
    if (res.ok) {
      fb.style.color = '#34d399';
      fb.textContent = `Success (${result.detected_format}): ${result.observations} observations -> ${result.total} prioritized findings!`;
      showToast(`Uploaded ${result.filename}: ${result.total} findings loaded!`, 'success');
      await initWorkspaces();
      await initReports();
      loadReport(result.report_filename || 'latest_report.json');
      switchTab('dashboard');
    } else {
      fb.style.color = '#f43f5e';
      fb.textContent = 'Upload failed: ' + (result.detail || 'Unknown error');
      showToast('Upload error: ' + (result.detail || 'Unknown error'), 'error');
    }
  } catch (e) {
    fb.style.color = '#f43f5e';
    fb.textContent = 'Network error: ' + e;
    showToast('Upload failed: ' + e, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = '📤 Upload, Parse & Correlate Report';
  }
}

function setNmapSample() {
  document.getElementById('import-nmap').value = 'examples/sample_nmap.xml';
}
function setOpenvasSample() {
  document.getElementById('import-openvas').value = 'examples/sample_openvas.xml';
}

// Multi-Scanner Import Run
async function runReportImport() {
  const nmapP = document.getElementById('import-nmap').value.trim();
  const openvasP = document.getElementById('import-openvas').value.trim();

  if (!nmapP && !openvasP) {
    showToast('Please specify at least one XML report path.', 'error');
    return;
  }

  const btn = document.getElementById('btn-import-run');
  const fb = document.getElementById('import-feedback');
  btn.disabled = true;
  btn.textContent = '⏳ Correlating Scanner Reports...';
  fb.style.display = 'block';
  fb.style.color = 'var(--accent)';
  fb.textContent = 'Parsing XML, hashing raw evidence, and correlating findings...';

  try {
    const res = await fetch('/api/import-reports', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': getCsrfToken()
      },
      body: JSON.stringify({ nmap_path: nmapP, openvas_path: openvasP, workspace_id: currentWorkspaceId })
    });
    const result = await res.json();
    if (res.ok) {
      fb.style.color = '#34d399';
      fb.textContent = `Successfully correlated ${result.total} findings across scanners!`;
      showToast('Import & correlation successful!', 'success');
      await initWorkspaces();
      await initReports();
      const targetFile = currentWorkspaceId === 'default' ? 'latest_report.json' : `ws_${currentWorkspaceId}_latest.json`;
      loadReport(targetFile);
      switchTab('dashboard');
    } else {
      fb.style.color = '#f43f5e';
      fb.textContent = 'Import error: ' + result.detail;
    }
  } catch(e) {
    fb.style.color = '#f43f5e';
    fb.textContent = 'Network error: ' + e;
  } finally {
    btn.disabled = false;
    btn.textContent = '🔄 Ingest & Cross-Correlate Scanners';
  }
}

// Evidence Ledger View
async function loadLedger() {
  const container = document.getElementById('ledger-nodes-list');
  container.innerHTML = 'Loading audit chain blocks...';
  try {
    const res = await fetch('/api/ledger');
    const data = await res.json();
    container.innerHTML = '';
    (data.blocks || []).reverse().forEach(b => {
      const node = document.createElement('div');
      node.className = 'ledger-block-node';
      node.innerHTML = `
        <div class="ledger-block-header">
          <div style="display:flex; align-items:center; gap:8px;">
            <span class="block-idx-badge">Block #${b.index}</span>
            <strong style="color:#fff; font-size:13.5px;">${b.event_type}</strong>
            <span style="font-size:12px; color:var(--text-dim);">by <code>${b.actor}</code></span>
          </div>
          <span style="font-size:12px; color:var(--text-dim); font-family:'JetBrains Mono',monospace;">${b.timestamp_utc}</span>
        </div>
        <div style="font-size:11.5px; font-family:'JetBrains Mono',monospace; color:var(--text-muted); margin-bottom:8px;">
          <div>Prev Hash: <span style="color:#64748b;">${(b.previous_hash || '').substring(0, 32)}...</span></div>
          <div>Block Hash: <strong style="color:var(--accent);">${b.block_hash}</strong></div>
        </div>
        <div style="background:#080d17; border:1px solid var(--border); border-radius:4px; padding:10px; font-size:11.5px; color:#cbd5e1; font-family:'JetBrains Mono',monospace; overflow-x:auto;">
          ${JSON.stringify(b.data, null, 2)}
        </div>
      `;
      container.appendChild(node);
    });
  } catch(e) {
    container.innerHTML = 'Error loading ledger: ' + e;
  }
}

async function verifyLedgerIntegrity() {
  const banner = document.getElementById('ledger-verification-banner');
  try {
    const res = await fetch('/api/integrity');
    const data = await res.json();
    if (data.valid) {
      banner.innerHTML = `
        <div style="background: rgba(16, 185, 129, 0.12); border: 1px solid #10b981; border-radius: var(--radius-md); padding: 16px; color: #34d399;">
          <strong>✅ Cryptographic Hash Chain Valid & Tamper-Evident</strong><br>
          <div style="font-size:12.5px; color:#cbd5e1; margin-top:4px;">
            Verified ${data.total_blocks} blocks. Merkle Root: <code>${data.merkle_root || 'N/A'}</code>
          </div>
        </div>
      `;
    } else {
      banner.innerHTML = `
        <div style="background: var(--critical-bg); border: 1px solid var(--critical); border-radius: var(--radius-md); padding: 16px; color: #fca5a5;">
          <strong>❌ Cryptographic Chain Discrepancy Detected</strong><br>
          ${data.error} at block index ${data.tampered_index}
        </div>
      `;
    }
  } catch(e) {
    banner.innerHTML = 'Verification failed: ' + e;
  }
}

async function anchorLedgerGit() {
  try {
    const res = await fetch('/api/integrity/anchor', {
      method: 'POST',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    const data = await res.json();
    showToast(`Ledger anchored! Tag: ${data.tag || data.status}`, 'success');
  } catch(e) {
    showToast('Anchor failed: ' + e, 'error');
  }
}

// Research Benchmarks View (E1-E5)
async function loadResearchBenchmarks() {
  try {
    const res = await fetch('/api/experiments');
    const data = await res.json();
    const e1 = data.experiments?.E1_masking_benchmark;
    const e3 = data.experiments?.E3_sensitivity_ablation;
    const e4 = data.experiments?.E4_integrity_redteam;

    if (e1) {
      document.getElementById('e1-results-content').innerHTML = `
        <div style="font-size:12px; color:var(--text-muted); margin-bottom:12px;">
          Dataset: <strong>${e1.sample_size_genuine_vulnerabilities}</strong> genuine vulnerabilities (Metasploitable & VulnHub).
          Zero-error upper bound (Rule of Three): <strong style="color:var(--accent);">${e1.rule_of_three_upper_bound_at_zero_error}</strong>
        </div>
        <table class="factor-table">
          <thead>
            <tr><th>Correlation Strategy</th><th>Masking Rate</th><th>95% Wilson CI</th><th>Dedup Reduction</th></tr>
          </thead>
          <tbody>
            ${(e1.strategies || []).map(s => `
              <tr>
                <td><strong>${s.strategy}</strong></td>
                <td style="color:${s.masking_rate === '0.0%' ? '#34d399' : '#f43f5e'}; font-weight:700;">${s.masking_rate}</td>
                <td><code>${s.masking_ci_formatted}</code></td>
                <td>${s.duplicate_reduction}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      `;
    }

    if (e3) {
      document.getElementById('e3-results-content').innerHTML = `
        <div style="font-size:12.5px; margin-bottom:12px;">
          Mean Kendall Tau: <strong style="color:var(--accent);">${e3.mean_kendall_tau}</strong> 
          (<span style="color:#34d399;">${e3.rank_stability_verdict}</span>)
        </div>
        <div style="font-size:12px; color:var(--text-muted); margin-bottom:8px;">Factor Ablation Impact (Rank Displacement):</div>
        <ul style="margin-left:20px; font-size:12px; color:#cbd5e1;">
          ${Object.entries(e3.factor_ablation_impact || {}).map(([f, info]) => `
            <li><strong>${f}</strong>: Kendall Tau ${info.kendall_tau} (Rank displacement ${info.rank_displacement}, ${info.relative_influence})</li>
          `).join('')}
        </ul>
      `;
    }

    if (e4) {
      document.getElementById('e4-results-content').innerHTML = `
        <div style="display:flex; gap:16px; margin-bottom:14px;">
          <div style="background:#080d17; padding:12px; border-radius:6px; border:1px solid var(--border); flex:1;">
            <span style="font-size:11px; color:var(--text-dim);">PLAIN HASH CHAIN DETECTION</span>
            <div style="font-size:18px; font-weight:800; color:#f43f5e;">${e4.detection_rate_plain_hash_chain}</div>
          </div>
          <div style="background:#080d17; padding:12px; border-radius:6px; border:1px solid var(--border); flex:1;">
            <span style="font-size:11px; color:var(--text-dim);">VULNSAGE EXTERNAL ANCHOR DEFENSE</span>
            <div style="font-size:18px; font-weight:800; color:#34d399;">${e4.detection_rate_with_external_anchor}</div>
          </div>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
          ${(e4.attack_scenarios || []).map(sc => `
            <div style="background:#080d17; border:1px solid var(--border); padding:10px; border-radius:6px; font-size:12px;">
              <strong style="color:#fff;">${sc.attack_vector}</strong><br>
              <span style="color:${sc.detection_status.includes('100%') ? '#34d399' : '#f97316'}; font-weight:700;">${sc.detection_status}</span>
            </div>
          `).join('')}
        </div>
      `;
    }
  } catch(e) {
    showToast('Failed to load experiments: ' + e, 'error');
  }
}

// System Health Diagnostics View
async function loadDiagnostics() {
  const container = document.getElementById('doctor-telemetry-content');
  container.innerHTML = 'Running live environment diagnostics...';
  try {
    const res = await fetch('/api/doctor');
    const d = await res.json();
    let html = `
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-bottom:20px;">
        <div class="glass-card">
          <span class="stat-label">Python Environment</span>
          <div style="font-size:22px; font-weight:800; color:var(--accent); font-family:'JetBrains Mono',monospace; margin-top:4px;">${d.python_version}</div>
        </div>
        <div class="glass-card">
          <span class="stat-label">Audit Ledger Storage</span>
          <div style="font-size:22px; font-weight:800; color:${d.ledger_verified ? '#34d399' : '#f43f5e'}; font-family:'JetBrains Mono',monospace; margin-top:4px;">
            ${d.ledger_verified ? `Verified (${d.ledger_blocks} blocks)` : 'Integrity Alert'}
          </div>
        </div>
      </div>
      <h4 style="font-size:14px; font-weight:700; color:#fff; margin-bottom:12px;">Detected Scanner Tool Status:</h4>
    `;

    for (const [tool, meta] of Object.entries(d.tools || {})) {
      const avail = meta.available;
      const isBuiltin = meta.builtin;
      const badgeCls = avail ? 'badge-low' : 'tag-ssvc-track';
      const badgeText = isBuiltin ? 'ACTIVE (BUILT-IN)' : (avail ? 'ACTIVE (EXTERNAL)' : 'OPTIONAL (FALLBACK ACTIVE)');
      html += `
        <div style="background:var(--bg-surface); border:1px solid var(--border); padding:14px 18px; border-radius:var(--radius-md); margin-bottom:10px; display:flex; justify-content:space-between; align-items:center; gap:12px;">
          <div>
            <strong style="color:#fff; font-size:14px;">${escapeHtml(tool)}</strong> - <span style="color:var(--text-muted); font-size:12.5px;">${escapeHtml(meta.description)}</span>
            <div style="font-size:11.5px; color:var(--text-dim); margin-top:4px;">Mode: <code>${escapeHtml(meta.install_command)}</code></div>
          </div>
          <span class="tag ${badgeCls}">${badgeText}</span>
        </div>
      `;
    }

    container.innerHTML = html;
  } catch(e) {
    container.innerHTML = 'Diagnostics failed: ' + e;
  }
}

// Red / Blue Agent Hub Functions
async function loadAgentsRegistry() {
  loadSchedulesUI();
  loadAuthStatusUI();
  const grid = document.getElementById('agents-registry-grid');
  if (!grid) return;
  try {
    const res = await fetch('/api/agents');
    const data = await res.json();
    grid.innerHTML = (data.agents || []).map(ag => {
      const isRed = ag.team === 'RED';
      const badgeCls = isRed ? 'badge-critical' : 'tag-ssvc-track';
      return `
        <div class="glass-card" style="padding:18px;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <span class="tag ${badgeCls}">${ag.team} TEAM AGENT</span>
            <span style="font-size:11px; color:#34d399; font-weight:700;">${escapeHtml(ag.status)}</span>
          </div>
          <h5 style="font-size:14.5px; font-weight:800; color:#fff; margin-bottom:6px;">${escapeHtml(ag.name)}</h5>
          <p style="font-size:12px; color:var(--text-muted); margin-bottom:10px;">${escapeHtml(ag.role)}</p>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            ${(ag.tools || []).map(t => `<span class="tag" style="background:#080d17; border:1px solid var(--border); color:#cbd5e1; font-size:10.5px;">${escapeHtml(t)}</span>`).join('')}
          </div>
        </div>
      `;
    }).join('');
  } catch (e) {
    grid.innerHTML = 'Failed to load agents: ' + e;
  }
}

async function runAgentPipelineUI() {
  const confirmed = document.getElementById('agent-confirm').checked;
  if (!confirmed) {
    showToast('Confirm written scope authorization before running agents!', 'error');
    return;
  }
  const target = document.getElementById('agent-target').value.trim();
  const maxScore = parseFloat(document.getElementById('agent-max-score').value || '85');
  const syncKev = document.getElementById('agent-sync-kev').checked;
  const failKev = document.getElementById('agent-fail-kev').checked;
  const webhookUrl = (document.getElementById('agent-webhook')?.value || '').trim();
  const btn = document.getElementById('btn-run-agents');
  const outBox = document.getElementById('agent-trace-output');

  btn.disabled = true;
  btn.textContent = '⏳ Orchestrating Red → Blue Agents...';
  outBox.innerHTML = '<div style="color:var(--accent);">Running multi-agent security orchestration pipeline...</div>';

  try {
    const res = await fetch('/api/agents/orchestrate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
      body: JSON.stringify({
        target: target,
        workspace_id: currentWorkspaceId,
        confirmed: true,
        max_score: maxScore,
        fail_on_kev: failKev,
        sync_intel: syncKev,
        webhook_url: webhookUrl
      })
    });
    const data = await res.json();
    if (!res.ok) {
      outBox.innerHTML = `<div style="color:#f43f5e;">Error: ${escapeHtml(data.detail || 'Pipeline failed')}</div>`;
      return;
    }
    const gate = data.policy_gate || {};
    outBox.innerHTML = `
      <div style="padding:10px 12px; border-radius:6px; margin-bottom:12px; border:1px solid ${gate.passed ? '#10b981' : '#f43f5e'}; background:${gate.passed ? 'rgba(16,185,129,0.12)' : 'rgba(244,63,94,0.12)'}; color:${gate.passed ? '#34d399' : '#fca5a5'};">
        <strong>${escapeHtml(gate.summary)}</strong>
      </div>
      ${(data.trace || []).map(step => `
        <div style="background:#080d17; border:1px solid var(--border); border-radius:6px; padding:10px; margin-bottom:8px;">
          <div style="display:flex; justify-content:space-between; font-size:11.5px; margin-bottom:4px;">
            <strong style="color:#fff;">[${escapeHtml(step.team)}] ${escapeHtml(step.agent)}</strong>
            <span style="color:var(--accent); font-family:'JetBrains Mono',monospace;">${escapeHtml(step.status)} • ${step.duration_ms} ms</span>
          </div>
          <div style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(step.detail)}</div>
        </div>
      `).join('')}
    `;
    showToast('Unified Agent Pipeline complete!', 'success');
    await initWorkspaces();
    await initReports();
    await loadWorkspaceLatest(currentWorkspaceId);
  } catch (e) {
    outBox.innerHTML = 'Pipeline error: ' + e;
  } finally {
    btn.disabled = false;
    btn.textContent = '⚡ Execute Unified Agent Pipeline';
  }
}

async function evaluatePolicyGateUI() {
  const filename = document.getElementById('report-select').value || 'latest_report.json';
  const maxScore = parseFloat(document.getElementById('agent-max-score')?.value || '85');
  const failKev = Boolean(document.getElementById('agent-fail-kev')?.checked);
  const outBox = document.getElementById('agent-trace-output');
  try {
    const res = await fetch('/api/policy/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
      body: JSON.stringify({ filename: filename, max_score: maxScore, fail_on_kev: failKev })
    });
    const gate = await res.json();
    outBox.innerHTML = `
      <div style="padding:12px; border-radius:6px; margin-bottom:10px; border:1px solid ${gate.passed ? '#10b981' : '#f43f5e'}; background:${gate.passed ? 'rgba(16,185,129,0.12)' : 'rgba(244,63,94,0.12)'}; color:${gate.passed ? '#34d399' : '#fca5a5'};">
        <strong>CI/CD Gate (Exit Code ${gate.exit_code}): ${escapeHtml(gate.summary)}</strong>
      </div>
      ${(gate.blockers || []).map(b => `
        <div style="background:#080d17; border:1px solid var(--border); padding:9px; border-radius:6px; margin-bottom:6px; font-size:12px;">
          <strong style="color:#fff;">${escapeHtml(b.title)}</strong> (<code>${escapeHtml(b.asset)}</code>) — Score ${b.score}, SSVC: ${escapeHtml(b.ssvc_action)}
        </div>
      `).join('')}
    `;
  } catch (e) {
    showToast('Gate evaluation failed: ' + e, 'error');
  }
}

async function syncLiveIntel() {
  showToast('Syncing live CISA KEV threat intelligence feed...', 'info');
  try {
    const res = await fetch('/api/threat-intel/sync', {
      method: 'POST',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    const d = await res.json();
    showToast(`Threat Intel (${d.status}): ${d.kev_entries} KEV entries ready`, d.status === 'synced' ? 'success' : 'info');
  } catch (e) {
    showToast('Sync failed: ' + e, 'error');
  }
}

async function loadSchedulesUI() {
  const box = document.getElementById('schedules-list');
  if (!box) return;
  try {
    const res = await fetch('/api/schedules');
    const data = await res.json();
    const list = data.schedules || [];
    if (list.length === 0) {
      box.innerHTML = '<div style="color:var(--text-dim);">No continuous schedules configured yet.</div>';
      return;
    }
    box.innerHTML = list.slice(0, 4).map(s => `
      <div style="display:flex; justify-content:space-between; align-items:center; padding:6px 8px; background:#080d17; border:1px solid var(--border); border-radius:6px; margin-bottom:6px;">
        <div><strong style="color:#fff;">${escapeHtml(s.target)}</strong> (${s.interval_minutes}m)</div>
        <button class="btn btn-outline btn-sm" style="padding:2px 8px; font-size:11px;" onclick="runScheduleNowUI(${s.id})">Run Now</button>
      </div>
    `).join('');
  } catch (e) { box.innerHTML = ''; }
}

async function createScheduleUI() {
  const target = document.getElementById('sched-target').value.trim();
  const interval = parseInt(document.getElementById('sched-interval').value || '60', 10);
  if (!target) { showToast('Enter a target URL/host for continuous schedule.', 'error'); return; }
  const webhook = (document.getElementById('agent-webhook')?.value || '').trim();
  const res = await fetch('/api/schedules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
    body: JSON.stringify({ workspace_id: currentWorkspaceId, target: target, interval_minutes: interval, webhook_url: webhook })
  });
  if (res.ok) {
    document.getElementById('sched-target').value = '';
    showToast('Continuous VAPT schedule saved!', 'success');
    loadSchedulesUI();
  }
}

async function runScheduleNowUI(id) {
  showToast('Running scheduled continuous VAPT check...', 'info');
  const res = await fetch(`/api/schedules/${id}/run`, { method: 'POST', headers: { 'X-CSRF-Token': getCsrfToken() } });
  if (res.ok) {
    showToast('Scheduled continuous check complete!', 'success');
    loadSchedulesUI();
    initWorkspaces();
    loadWorkspaceLatest(currentWorkspaceId);
  }
}

async function dispatchSoarUI() {
  const url = (document.getElementById('agent-webhook')?.value || '').trim();
  if (!url) { showToast('Enter a SOAR / Slack / Teams Webhook URL in the left card first.', 'error'); return; }
  const fn = document.getElementById('report-select').value || 'latest_report.json';
  const res = await fetch('/api/soar/dispatch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
    body: JSON.stringify({ webhook_url: url, filename: fn, min_score: 65.0 })
  });
  const d = await res.json();
  if (res.ok) showToast(`SOAR Dispatched: ${d.urgent_count} urgent alerts sent (HTTP ${d.http_status})`, 'success');
  else showToast(d.detail || 'SOAR dispatch failed', 'error');
}

async function loadAuthStatusUI() {
  const lbl = document.getElementById('auth-status-label');
  if (!lbl) return;
  try {
    const res = await fetch('/api/auth/status');
    const d = await res.json();
    lbl.textContent = `Mode: ${d.auth_enforced ? 'STRICT RBAC ENFORCED' : 'Local Dev Mode (set VULNSAGE_AUTH_REQUIRED=1 to enforce)'} • ${(d.keys || []).length} key(s)`;
  } catch (e) {}
}

async function createApiKeyUI() {
  const label = document.getElementById('apikey-label').value.trim() || 'CI/CD Client';
  const role = document.getElementById('apikey-role').value;
  const res = await fetch('/api/auth/keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': getCsrfToken() },
    body: JSON.stringify({ label: label, role: role })
  });
  const d = await res.json();
  if (res.ok) {
    document.getElementById('apikey-output').textContent = `Key (${d.role}): ${d.api_key}`;
    showToast('RBAC API Key generated!', 'success');
    loadAuthStatusUI();
  }
}

async function resetRuntimeDataUI() {
  if (!confirm('Clear all generated reports, uploaded evidence, and workspace history? (Clean reset to Genesis Block #0)')) {
    return;
  }
  try {
    const res = await fetch('/api/system/reset', {
      method: 'POST',
      headers: { 'X-CSRF-Token': getCsrfToken() }
    });
    if (res.ok) {
      showToast('All runtime test/scan data cleared cleanly!', 'success');
      currentWorkspaceId = 'default';
      await initWorkspaces();
      await initReports();
      switchTab('dashboard');
    } else {
      showToast('Reset failed', 'error');
    }
  } catch (e) {
    showToast('Reset error: ' + e, 'error');
  }
}

// Initial Bootstrap
window.addEventListener('DOMContentLoaded', () => {
  initWorkspaces();
  initReports();
  initUploadDropzone();
});
</script>

</body>
</html>
"""
