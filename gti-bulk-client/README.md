# Google Threat Intelligence (GTI) — Bulk Search MCP Client

A Web UI dashboard and MCP client for bulk searching **File Hashes (MD5/SHA-1/SHA-256)**, **Domains**, **IP Addresses (IPv4/IPv6)**, and **URLs** against the local Google Threat Intelligence MCP Server (`../mcp-security/server/gti`), with **AbuseIPDB enrichment for IP address indicators**.

## Features

- **Automatic Indicator Detection & Refanging**:
  - Paste mixed lists of indicators or upload a `.csv` / `.txt` file.
  - Automatically refangs defanged indicators (`hxxps://`, `[.]`, `(.)`, `[:]`) and classifies each input into `hash`, `domain`, `ip`, or `url` (CVEs are skipped).
- **Direct Deterministic MCP Tool Calls + IP-Only AbuseIPDB**:
  - Connects to `mcp-security/server/gti/gti_mcp/server.py` over standard MCP `stdio` transport.
  - Dispatches concurrent tool calls:
    - `hash` -> `get_file_report`
    - `domain` -> `get_domain_report`
    - `ip` -> `get_ip_address_report` + AbuseIPDB `/api/v2/check`
    - `url` -> `get_url_report`
  - Automatically resolves fallback threat actors / malware families via GTI relationships and cross-vendor threat actor aliases (Microsoft, Recorded Future, CrowdStrike).
- **Investigation Field Schema (UI & CSV Export)**:
  - **Common GTI / VirusTotal fields (Hash, Domain, IP, URL)**:
    `TI G_verdict`, `TI G_score`, `Virustotal | detections`, `Virustotal | as_owner`, `Virustotal | country`, `Virustotal | Certificate`, `Virustotal | tags`, `Virustotal | VT link`, `TI ICDC | Last_seen`, `TI ICDC | Associated_Actors`, `TI ICDC | Associated_Malware`, `Associated Threat Actor`.
  - **IP-only AbuseIPDB fields**:
    `AbuseIPDB | abuseConfidenceScore`, `AbuseIPDB | countryCode`, `AbuseIPDB | domain`, `AbuseIPDB | hostnames`, `AbuseIPDB | isp`, `AbuseIPDB | lastReportedAt`, `AbuseIPDB | totalReports`, `AbuseIPDB | Web offences`, `AbuseIPDB | abuseipdb link`.

## Quick Start (Bring Your Own API Keys)

No `.env` file or server-side API key environment variables are required. Users enter their own keys directly in the **API Keys** menu in the browser UI (stored in `sessionStorage` for the active browser tab only):
- **VirusTotal / GTI API Key** (required)
- **AbuseIPDB Key 1 & Key 2** (optional, IP indicators only, auto-rotates after 100 calls or HTTP 429)

1. **Start the Web UI Server**:
   ```powershell
   python gti-bulk-client/app.py
   ```
   Then open **http://127.0.0.1:8080** in your browser.

2. **Run Tests**:
   ```powershell
   pytest gti-bulk-client/tests/test_bulk_client.py -v
   ```
