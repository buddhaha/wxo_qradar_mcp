# WatsonX Orchestrate + QRadar MCP Demo (SaaS)

Connecting **WatsonX Orchestrate SaaS** to the **IBM QRadar MCP server** running locally in Docker. The MCP server reaches the QRadar API over VPN using Basic Auth, adds AbuseIPDB and GreyNoise enrichment, and exposes one high-level `investigate_offense` action for the demo workflow through a public ngrok URL.

![Agent in wxo integrated to Qradar](img/wxo_qradar_mcp_saas.png)

## Architecture

```
MacBook Host
├── VPN ──────────────────────────────────────────► QRadar API
├── Docker: qradar-mcp-server (port 8008)
│   ├── Basic auth to QRadar (QRADAR_USERNAME + QRADAR_PASSWORD)
│   ├── Threat intel lookups (AbuseIPDB + GreyNoise)
│   └── Bearer auth for MCP endpoint (MCP_API_KEY)
├── ngrok tunnel ─────────────────────────────────► IBM Cloud
│   └── https://<random>.ngrok-free.app → localhost:8008
└── WXO SaaS (IBM Cloud)
    └── Calls MCP tools via https://<random>.ngrok-free.app/mcp
```

## Mermaid Diagrams

### 1. Implementation Architecture

```mermaid
flowchart LR
    Analyst["WXO User<br/>fokt_demo_1"] -->|chat session| WXO["watsonx Orchestrate SaaS<br/>QRadar_FOKT_Demo_Triage"]
    WXO -->|tool calls| Toolkit["MCP Toolkit<br/>qradar-toolkit"]
    Toolkit -->|HTTPS + Bearer MCP_API_KEY| Ngrok["ngrok public URL<br/>https://.../mcp"]

    subgraph Local["MacBook Host"]
        Ngrok -->|HTTP tunnel to localhost:8008| MCP["Local MCP Server<br/>qradar-mcp-server :8008"]
        MCP -->|HTTPS + Basic Auth<br/>QRADAR_USERNAME / QRADAR_PASSWORD| VPN["VPN Tunnel"]
        VPN --> QRadar["IBM QRadar API<br/>offenses, notes, assignment, severity"]
        MCP -->|HTTPS + API key<br/>ABUSEIPDB_API_KEY| Abuse["AbuseIPDB API"]
        MCP -->|HTTPS + API key<br/>GREYNOISE_API_KEY| GreyNoise["GreyNoise API"]
    end

    QRadar --> Users["QRadar users<br/>fokt_demo_1 / fokt_demo_2 / fokt"]
```

### 2. Demo Workflow

```mermaid
sequenceDiagram
    participant U as fokt_demo_1
    participant A as WXO Agent<br/>QRadar_FOKT_Demo_Triage
    participant M as MCP Tool<br/>investigate_offense
    participant Q as QRadar
    participant B as AbuseIPDB
    participant G as GreyNoise

    U->>A: Show offenses assigned to fokt_demo_1
    A->>Q: qradar_get /siem/offenses<br/>filter assigned_to=fokt_demo_1
    Q-->>A: Open assigned offenses
    A-->>U: List latest assigned offenses

    U->>A: Investigate the latest assigned offense
    A->>Q: qradar_get latest OPEN offense for fokt_demo_1
    Q-->>A: offense_id
    A->>M: investigate_offense(offense_id)

    M->>Q: Get offense details
    M->>Q: Resolve source IPs
    Q-->>M: source IP list

    loop for each source IP
        M->>B: Check IP reputation
        B-->>M: AbuseIPDB result
        M->>G: Check IP reputation
        G-->>M: GreyNoise result
    end

    M->>Q: Add AbuseIPDB note
    M->>Q: Add GreyNoise note
    M->>Q: Add final triage summary note

    alt critical findings present
        M->>Q: Set severity to 9
        M->>Q: Assign offense to fokt
    else no critical findings
        M->>Q: Set severity to 5
        M->>Q: Assign offense to fokt_demo_2
    end

    M-->>A: Investigation result
    A-->>U: Summary of actions taken
```

## MCP Overview

The current MCP design keeps the QRadar integration as a single public MCP server and exposes:

- generic QRadar tools for inspection and troubleshooting
- threat-intel lookups for AbuseIPDB and GreyNoise
- one orchestrated demo action, `investigate_offense(offense_id)`, which:
  - resolves source IPs for the offense
  - writes an AbuseIPDB note
  - writes a GreyNoise note
  - writes a final triage summary note
  - sets severity to `5` or `9`
  - reassigns the offense to `fokt_demo_2` or `fokt`

This keeps the WXO agent simple and makes the live demo much more deterministic.

## Prerequisites

- Docker (Rancher Desktop or Colima)
- Python 3.11 venv with `ibm-watsonx-orchestrate` installed
- VPN connected (for QRadar access)
- [ngrok](https://ngrok.com) account and CLI installed (`brew install ngrok`)

---

## Step 1 — Configure credentials

Copy `.env.template` to `.env` and fill in your values:

```bash
cp .env.template .env
```

```
# WatsonX Orchestrate SaaS
WO_INSTANCE=<your-wxo-instance-url>
WO_API_KEY=<your-wxo-api-key>

# QRadar API (Basic auth — username/password)
QRADAR_HOST=https://<your-qradar-console>
QRADAR_USERNAME=<your-username>
QRADAR_PASSWORD=<your-password>
QRADAR_VERIFY_SSL=false
QRADAR_API_VERSION=20.0

# Threat intelligence enrichment
ABUSEIPDB_API_KEY=<your-abuseipdb-api-key>
GREYNOISE_API_KEY=<your-greynoise-api-key>

# MCP server Bearer token — WXO authenticates to the MCP server with this
# Generate with: openssl rand -base64 32
MCP_API_KEY=<choose-a-secure-random-key>
```

---

## Step 2 — Clone & build the QRadar MCP server

```bash
cd docker/qradar-mcp-server
git clone https://github.com/IBM/qradar-mcp-server.git qradar-mcp-server
```

Build and start:

```bash
docker-compose --env-file ../../.env up -d --build
```

This single MCP server now exposes:

- Generic QRadar API tools (`qradar_get`, `qradar_discover`, `qradar_execute`, `qradar_delete`)
- Workflow helpers (`get_offense_source_ips`, `get_offense_notes`, `add_offense_note`, `assign_offense`, `close_offense`, `set_offense_severity`, `search_events`, `find_similar_offenses`, `investigate_offense`)
- Threat-intel lookups (`check_ip_abuseipdb`, `check_ip_greynoise`)

For the current demo, the important high-level action is `investigate_offense(offense_id)`.

Verify it's working:

```bash
# Health check (no auth required)
curl http://localhost:8008/health

# Tool list (auth required)
#load .env
source .env
# test api
curl -H "Authorization: Bearer $MCP_API_KEY" http://localhost:8008/tools

# Test a real QRadar query (make sure VPN is turned on to access QRadar)
curl -X POST http://localhost:8008/tools/call \
  -H "Authorization: Bearer $MCP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "qradar_get", "arguments": {"endpoint": "/siem/offenses", "range": "0-4"}}'

# Verify the high-level demo action exists
curl -s -H "Authorization: Bearer $MCP_API_KEY" http://localhost:8008/tools | grep investigate_offense
```

---

## Step 3 — Expose the MCP server via ngrok

SaaS WXO runs in IBM Cloud and cannot reach `localhost`. Use ngrok to create a public HTTPS tunnel:

```bash
ngrok http 8008
```

Note the forwarding URL — it looks like `https://<random>.ngrok-free.app`. You will use this in Steps 4 and 5.

> Keep this terminal open for the duration of the demo. The URL changes every time ngrok restarts (unless you have a paid ngrok account with a static domain).

---

## Step 4 — Connect the ADK to WXO SaaS

```bash
source venv/bin/activate
orchestrate env activate remote
```

> If `remote` env doesn't exist yet, create it:
> ```bash
> orchestrate env add remote --url $WO_INSTANCE --api-key $WO_API_KEY
> orchestrate env activate remote
> ```

---

## Step 5 — Register the MCP connection

```bash
# Create connection entry
# Skip this if qradar-mcp-conn already exists
orchestrate connections add --app-id qradar-mcp-conn

# Configure as bearer auth for both draft and live environments
orchestrate connections configure \
  --app-id qradar-mcp-conn \
  --kind bearer \
  --type team \
  --env draft \
  --url https://<random>.ngrok-free.app

orchestrate connections configure \
  --app-id qradar-mcp-conn \
  --kind bearer \
  --type team \
  --env live \
  --url https://<random>.ngrok-free.app

# Set the bearer token for both environments
orchestrate connections set-credentials \
  --app-id qradar-mcp-conn \
  --env draft \
  --token <MCP_API_KEY>

orchestrate connections set-credentials \
  --app-id qradar-mcp-conn \
  --env live \
  --token <MCP_API_KEY>
```

---

## Step 6 — Import the QRadar MCP toolkit

```bash
orchestrate toolkits add \
  --kind mcp \
  --name qradar-toolkit \
  --description "IBM QRadar SIEM and threat-intel tools via MCP" \
  --url https://<random>.ngrok-free.app/mcp \
  --transport streamable_http \
  --app-id qradar-mcp-conn
```

Verify:

```bash
orchestrate toolkits list
```

---

## Step 7 — Import and deploy the WXO agent

For the focused live demo, the only required agent is `QRadar_FOKT_Demo_Triage`.

```bash
orchestrate agents import -f adk-project/agents/fokt-demo-triage.yaml
orchestrate agents deploy -n QRadar_FOKT_Demo_Triage
```

## Step 8 — Open WXO SaaS and test

Open your WXO SaaS instance in the browser, select **QRadar_FOKT_Demo_Triage** and try:

- "Show offenses assigned to fokt_demo_1"
- "Investigate the latest assigned offense"
- "Investigate offense 15430"

---

## Focused Demo Flow

This repo now includes a dedicated WXO demo agent for the exact `fokt_demo_1` handoff workflow. This is the primary implementation path in the repo:

- Analyst user: `fokt_demo_1`
- Low-risk handoff target: `fokt_demo_2`
- Critical handoff target: `fokt`

### What the demo agent does

The agent in [fokt-demo-triage.yaml](/Users/mirekfokt/Projects/2026_03_wxo_ADK/adk-project/agents/fokt-demo-triage.yaml) is designed for a deterministic live demo:

1. Lists OPEN offenses assigned to `fokt_demo_1`
2. Investigates a selected offense, or defaults to the latest assigned one
3. Calls the single MCP action tool `investigate_offense`
4. The MCP tool:
   - resolves source IPs
   - writes an AbuseIPDB note
   - writes a GreyNoise note
   - writes a final triage summary note
   - applies the branching action:
   - no critical findings -> severity `5`, assign to `fokt_demo_2`
   - critical findings present -> severity `9`, assign to `fokt`

### Recommended WXO prompts

Use these prompts in order during the demo:

- `Show offenses assigned to fokt_demo_1`
- `Investigate the latest assigned offense`
- `Investigate offense 15430`

### Pre-demo preparation

You already staged the latest offenses for the demo by assigning them to `fokt_demo_1`.

If you need to refresh the toolkit because the MCP tool list changed, re-import it:

```bash
orchestrate toolkits remove --name qradar-toolkit

orchestrate toolkits add \
  --kind mcp \
  --name qradar-toolkit \
  --description "IBM QRadar SIEM and threat-intel tools via MCP" \
  --url https://<random>.ngrok-free.app/mcp \
  --transport streamable_http \
  --app-id qradar-mcp-conn
```

Then re-import the focused demo agent if needed:

```bash
orchestrate agents import -f adk-project/agents/fokt-demo-triage.yaml
orchestrate agents deploy -n QRadar_FOKT_Demo_Triage
```

---

## Project structure

```
.
├── .env                                    # Credentials (never commit)
├── .env.template                           # Credentials template
├── adk-project/
│   └── agents/
│       ├── fokt-demo-triage.yaml          # Focused analyst demo flow for fokt_demo_1
│       └── qradar-agent.yaml              # Generic QRadar Security Agent
└── docker/
    └── qradar-mcp-server/
        ├── docker-compose.yml             # Runs MCP server on port 8008
        ├── qradar-mcp-server/             # Cloned from GitHub (gitignored)
        └── src/                           # Modified MCP server source (tracked)
            ├── server.py                  # HTTP/SSE server + Bearer auth
            ├── config.py                  # Env var loading (SEC token or Basic auth)
            ├── auth.py                    # Auth header builder
            ├── client.py                  # QRadar REST API client
            ├── threat_intel.py            # AbuseIPDB and GreyNoise helpers
            └── tools.py                   # Generic QRadar tools + SOC workflow helpers
```

---

## Modifications to the upstream QRadar MCP server

The `docker/qradar-mcp-server/src/` directory is tracked in this repo with the following changes applied on top of [IBM/qradar-mcp-server](https://github.com/IBM/qradar-mcp-server):

### `src/auth.py`
Added Basic Auth support alongside the existing SEC token mode. Priority: SEC token (`QRADAR_API_TOKEN`) if set, otherwise Basic Auth (`QRADAR_USERNAME` + `QRADAR_PASSWORD`).

```python
# Basic auth header generated as:
Authorization: Basic base64(QRADAR_USERNAME:QRADAR_PASSWORD)
```

### `src/config.py`
Added `QRADAR_USERNAME` and `QRADAR_PASSWORD` env var reading. Both are passed to `QRadarAuth` via the `headers` property.

### `src/client.py`
Added `username` and `password` constructor parameters, forwarded to `QRadarConfig`.

### `src/server.py`
Added **Streamable HTTP** transport at `/mcp` using `StreamableHTTPSessionManager`. WXO SaaS uses this newer MCP transport — the upstream server only exposes `/sse` (SSE transport), which WXO rejects with HTTP 400.

### `src/tools.py`
Expanded the generic QRadar MCP toolkit with workflow-specific helpers for:

- offense source IP resolution
- offense note retrieval and creation
- offense assignment and closure
- offense severity updates
- synchronous AQL execution
- similar-offense lookups based on source address history
- a single `investigate_offense` action that performs the end-to-end demo workflow used by `QRadar_FOKT_Demo_Triage`

### `src/threat_intel.py`
Added AbuseIPDB and GreyNoise integrations so the same MCP server can enrich QRadar offenses without exposing a second public MCP endpoint.

---

## Troubleshooting

### "The connections qradar-mcp-conn are not fully configured"

WXO has two environments: **draft** (used during toolkit import) and **live** (used by deployed agents). Both must be configured independently.

If you see this error in the agent chat, the `live` environment credentials are missing. Fix:

```bash
orchestrate connections configure \
  --app-id qradar-mcp-conn \
  --kind bearer \
  --type team \
  --env live \
  --url https://<random>.ngrok-free.app

orchestrate connections set-credentials \
  --app-id qradar-mcp-conn \
  --env live \
  --token <MCP_API_KEY>
```

Verify both environments show ✅:

```bash
orchestrate connections list
```

### ngrok URL changed after restart

If ngrok restarts, its URL changes (free tier). Update the connection URL for both environments and re-import the toolkit:

```bash
# Update connection URL
orchestrate connections configure --app-id qradar-mcp-conn --kind bearer --type team --env draft --url https://<new-url>.ngrok-free.app
orchestrate connections configure --app-id qradar-mcp-conn --kind bearer --type team --env live  --url https://<new-url>.ngrok-free.app

# Re-import toolkit with new URL
orchestrate toolkits remove --name qradar-toolkit
orchestrate toolkits add \
  --kind mcp \
  --name qradar-toolkit \
  --description "IBM QRadar SIEM and threat-intel tools via MCP" \
  --url https://<new-url>.ngrok-free.app/mcp \
  --transport streamable_http \
  --app-id qradar-mcp-conn
```

---

## Notes

- `network_mode: "host"` is Linux-only — docker-compose uses port mapping, MCP server listens on host port **8008**
- The MCP server supports two QRadar auth modes: SEC token (`QRADAR_API_TOKEN`) or Basic auth (`QRADAR_USERNAME` + `QRADAR_PASSWORD`)
- The same MCP server now also exposes AbuseIPDB and GreyNoise enrichment tools, so only one public ngrok URL is needed
- ngrok free tier assigns a random URL on each restart — update the connection and toolkit URL if ngrok restarts
- WXO connections must be configured for **both** `draft` and `live` environments — `draft` is used when importing toolkits, `live` is used by deployed agents
