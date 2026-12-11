# SentinelAI System Architecture & Data Flow Diagrams

## 1. End-to-End System Architecture

```mermaid
flowchart LR
  Tab["Browser Tab (HTTP/HTTPS)"] -->|"onCommitted / SPA / onUpdated"| SW["MV3 Service Worker"]
  Hover["Link Hover (content/link-hover.js)"] -->|"75ms Debounce + Shadow DOM"| SW
  Popup["Extension Popup"] -->|"Auto-Scan or Manual URL"| SW
  SW -->|"Cache Hit (15m TTL)"| Popup
  SW -->|"POST /api/v1/analyze"| API["FastAPI Backend (:8001 / :8000)"]
  API --> FE["URL Feature Extractor (40 features + 3-View Char N-Gram)"]
  API --> ML["ML Engine (LightGBM + Multi-View OOF)"]
  API --> TI["Threat Intel + Tranco & OpenPhish Cache"]
  FE --> Risk["Risk Engine: R = 0.50M + 0.30T + 0.20D"]
  ML --> Risk
  TI --> Risk
  Risk -->|"SAFE / SUSPICIOUS / UNSAFE / INCONCLUSIVE"| SW
  SW -->|"Opt-in Only: UNSAFE Redirect + DNR"| Warn["warning.html Interstitial"]
  Popup -->|"On Demand: View Full Analysis"| Detail["GET /api/v1/analyze/{scan_id}"]
  Options["Extension Reports & Options (options.html)"] -->|"SVG Graphs & Details Modal"| Detail
  Detail --> SHAP["shap.TreeExplainer"]
  Detail --> DI["RDAP / DNS / TLS Lookup"]
  Detail --> PDF["GET /api/v1/analyze/{scan_id}/report (2-Page Graphical PDF)"]
  Portal["Web Reports Portal (GET /dashboard)"] --> API
  API --> DB["MongoDB / Local JSON Fallback"]
```

## 2. Pre-Click Link-Hover & Two-Stage Blocking Sequence

```mermaid
sequenceDiagram
  participant User as User Mouse / Tab
  participant Hover as link-hover.js (Shadow DOM)
  participant DNR as Chrome DNR Engine
  participant SW as MV3 Service Worker
  participant API as FastAPI Risk Engine

  User->>Hover: Hover over <a href="https://...">
  Hover->>SW: CHECK_LINK_HOVER (after 180ms debounce)
  SW->>API: POST /api/v1/analyze (save_history=false)
  API-->>SW: Verdict + Risk Score + Reason
  SW-->>Hover: Cached verdict
  Hover-->>User: Render floating tooltip near link

  User->>Tab: Click link / navigate
  alt Opt-in Blocking Enabled & Known Unsafe
    Tab->>DNR: Main-frame request matches dynamic/static rule
    DNR-->>Tab: Immediate redirect to warning.html
  else Standard Non-Blocking Mode (Default)
    Tab->>SW: webNavigation.onCommitted / onUpdated
    SW->>API: POST /api/v1/analyze
    API-->>SW: Verdict
    SW-->>User: Update toolbar badge & popup card
  end
```

## 3. MongoDB Collections & Privacy Architecture

```mermaid
erDiagram
  USERS ||--|| USER_PREFERENCES : "user_id (unique)"
  USERS ||--o{ SCANS : "user_id + created_at (opt-in only)"
  SCANS ||--o{ FEEDBACK : "scan_id + created_at"
  EPHEMERAL_SCANS {
    string scan_id
    string expires_at
  }
  THREAT_INTELLIGENCE {
    string indicator
    string source
    string status
    string expires_at
  }
```
