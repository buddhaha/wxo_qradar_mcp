# WatsonX Orchestrate + QRadar MCP Demo

Local demo connecting **WatsonX Orchestrate Developer Edition** to the **IBM QRadar MCP server** running in Docker. The MCP server reaches the QRadar API over VPN using Basic Auth (username/password).

![Agent in wxo integrated to Qradar](img/wxo_mcp_qradar.png)

## Architecture

```
MacBook Host
├── VPN ──────────────────────────────────────────► QRadar API
├── Docker: qradar-mcp-server (port 8008)
│   ├── Basic auth to QRadar (QRADAR_USERNAME + QRADAR_PASSWORD)
│   └── Bearer auth for MCP endpoint (MCP_API_KEY)
└── Docker: WXO Developer Edition
    └── Calls MCP tools via http://host.docker.internal:8008/sse
```

## Prerequisites

- Docker (Rancher Desktop or Colima)
- Python 3.11 venv with `ibm-watsonx-orchestrate` installed
- VPN connected (for QRadar access)

---

## Step 1 — Configure credentials

Copy `.env.template` to `.env` and fill in your values:

```bash
cp .env.template .env
```

```
# WatsonX Orchestrate Developer Edition
WO_DEVELOPER_EDITION_SOURCE=orchestrate
WO_INSTANCE=<your-wxo-instance-url>
WO_API_KEY=<your-wxo-api-key>

# QRadar API (Basic auth — username/password)
QRADAR_HOST=https://<your-qradar-console>
QRADAR_USERNAME=<your-username>
QRADAR_PASSWORD=<your-password>
QRADAR_VERIFY_SSL=false

# MCP server Bearer token — WXO authenticates to the MCP server with this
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

Verify it's working:

```bash
# Health check (no auth required)
curl http://localhost:8008/health

# Tool list (auth required)
curl -H "Authorization: Bearer <MCP_API_KEY>" http://localhost:8008/tools

# Test a real QRadar query
curl -X POST http://localhost:8008/tools/call \
  -H "Authorization: Bearer <MCP_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"name": "qradar_get", "arguments": {"endpoint": "/siem/offenses", "range": "0-4"}}'
```

---

## Step 3 — Start WatsonX Orchestrate Developer Edition

In a terminal (with venv activated):

```bash
source venv/bin/activate
orchestrate env activate local
orchestrate server start --env-file=.env
```

Wait for: `Orchestrate services initialized successfully`

---

## Step 4 — Register the MCP connection

In a new terminal tab:

```bash
source venv/bin/activate
orchestrate env activate local

# Create connection entry
orchestrate connections add --app-id qradar-mcp-conn

# Configure as bearer auth
orchestrate connections configure \
  --app-id qradar-mcp-conn \
  --kind bearer \
  --type team \
  --env draft \
  --url http://host.docker.internal:8008

# Set the bearer token
orchestrate connections set-credentials \
  --app-id qradar-mcp-conn \
  --env draft \
  --token <MCP_API_KEY>
```

---

## Step 5 — Import the QRadar MCP toolkit

```bash
orchestrate toolkits add \
  --kind mcp \
  --name qradar-toolkit \
  --description "IBM QRadar SIEM tools via MCP" \
  --url http://host.docker.internal:8008/sse \
  --transport sse \
  --app-id qradar-mcp-conn
```

Verify:

```bash
orchestrate toolkits list
```

---

## Step 6 — Import and deploy the QRadar agent

```bash
orchestrate agents import -f adk-project/agents/qradar-agent.yaml
orchestrate agents deploy -n QRadar_Security_Agent
```

---

## Step 7 — Start the chat UI

```bash
orchestrate chat start
```

Select **QRadar_Security_Agent** and try:

- "Show me the latest open offenses"
- "Get offenses with severity above 7"
- "Show me the available QRadar API endpoints for network activity"

---

## Project structure

```
.
├── .env                                    # Credentials (never commit)
├── adk-project/
│   └── agents/
│       └── qradar-agent.yaml              # QRadar Security Agent definition
└── docker/
    └── qradar-mcp-server/
        ├── Dockerfile                     # Built from cloned GitHub source
        ├── docker-compose.yml             # Runs MCP server on port 8008
        └── src/                           # MCP server source (cloned from GitHub)
            ├── server.py                  # HTTP/SSE server + Bearer auth
            ├── config.py                  # Env var loading (SEC token or Basic auth)
            ├── auth.py                    # Auth header builder
            ├── client.py                  # QRadar REST API client
            └── tools.py                  # 4 MCP tools (get/delete/discover/execute)
```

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

---

## Notes

- `network_mode: "host"` is Linux-only — the docker-compose uses port mapping instead, and WXO reaches the MCP server via `host.docker.internal:8008`
- The MCP server supports two QRadar auth modes: SEC token (`QRADAR_API_TOKEN`) or Basic auth (`QRADAR_USERNAME` + `QRADAR_PASSWORD`)
- Port 8001 was already in use (Lima/WXO), so the MCP server is mapped to **8008** on the host
