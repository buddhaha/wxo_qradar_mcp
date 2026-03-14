# WatsonX Orchestrate + QRadar MCP Demo (SaaS)

Connecting **WatsonX Orchestrate SaaS** to the **IBM QRadar MCP server** running locally in Docker. The MCP server reaches the QRadar API over VPN using Basic Auth, and is exposed to IBM Cloud via an ngrok tunnel.

![Agent in wxo integrated to Qradar](img/wxo_qradar_mcp_saas.png)

## Architecture

```
MacBook Host
├── VPN ──────────────────────────────────────────► QRadar API
├── Docker: qradar-mcp-server (port 8008)
│   ├── Basic auth to QRadar (QRADAR_USERNAME + QRADAR_PASSWORD)
│   └── Bearer auth for MCP endpoint (MCP_API_KEY)
├── ngrok tunnel ─────────────────────────────────► IBM Cloud
│   └── https://<random>.ngrok-free.app → localhost:8008
└── WXO SaaS (IBM Cloud)
    └── Calls MCP tools via https://<random>.ngrok-free.app/mcp
```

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
> orchestrate env add remote --url <WO_INSTANCE> --api-key <WO_API_KEY>
> orchestrate env activate remote
> ```

---

## Step 5 — Register the MCP connection

```bash
# Create connection entry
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
  --description "IBM QRadar SIEM tools via MCP" \
  --url https://<random>.ngrok-free.app/mcp \
  --transport streamable_http \
  --app-id qradar-mcp-conn
```

Verify:

```bash
orchestrate toolkits list
```

---

## Step 7 — Import and deploy the QRadar agent

```bash
orchestrate agents import -f adk-project/agents/qradar-agent.yaml
orchestrate agents deploy -n QRadar_Security_Agent
```

---

## Step 8 — Open WXO SaaS and test

Open your WXO SaaS instance in the browser, select **QRadar_Security_Agent** and try:

- "Show me the latest open offenses"
- "Get offenses with severity above 7"
- "Show me the available QRadar API endpoints for network activity"

---

## Project structure

```
.
├── .env                                    # Credentials (never commit)
├── .env.template                           # Credentials template
├── adk-project/
│   └── agents/
│       └── qradar-agent.yaml              # QRadar Security Agent definition
└── docker/
    └── qradar-mcp-server/
        ├── docker-compose.yml             # Runs MCP server on port 8008
        ├── qradar-mcp-server/             # Cloned from GitHub (gitignored)
        └── src/                           # Modified MCP server source (tracked)
            ├── server.py                  # HTTP/SSE server + Bearer auth
            ├── config.py                  # Env var loading (SEC token or Basic auth)
            ├── auth.py                    # Auth header builder
            ├── client.py                  # QRadar REST API client
            └── tools.py                  # 4 MCP tools (get/delete/discover/execute)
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
orchestrate toolkits delete --name qradar-toolkit
orchestrate toolkits add \
  --kind mcp \
  --name qradar-toolkit \
  --description "IBM QRadar SIEM tools via MCP" \
  --url https://<new-url>.ngrok-free.app/mcp \
  --transport streamable_http \
  --app-id qradar-mcp-conn
```

---

## Notes

- `network_mode: "host"` is Linux-only — docker-compose uses port mapping, MCP server listens on host port **8008**
- The MCP server supports two QRadar auth modes: SEC token (`QRADAR_API_TOKEN`) or Basic auth (`QRADAR_USERNAME` + `QRADAR_PASSWORD`)
- ngrok free tier assigns a random URL on each restart — update the connection and toolkit URL if ngrok restarts
- WXO connections must be configured for **both** `draft` and `live` environments — `draft` is used when importing toolkits, `live` is used by deployed agents
