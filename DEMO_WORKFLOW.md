# QRadar + WXO Single-Agent Demo Workflow

## Overview

This demo shows how a single watsonx Orchestrate agent can triage QRadar offenses through one high-level MCP action.

The implemented flow is:

1. Pre-stage recent open offenses by assigning them to `fokt_demo_1`
2. `fokt_demo_1` opens WXO and asks for their assigned offenses
3. The WXO agent `QRadar_FOKT_Demo_Triage` selects an offense and calls `investigate_offense(offense_id)`
4. The MCP server enriches the offense with AbuseIPDB and GreyNoise
5. The MCP server writes structured notes back into QRadar
6. The MCP server decides whether the offense is critical
7. If non-critical:
   - set severity to `5`
   - assign to `fokt_demo_2`
8. If critical:
   - set severity to `9`
   - assign to `fokt`

This is the current implementation used by the repo and README.

---

## Roles

| Role | User / Component | Responsibility |
|------|------------------|----------------|
| Analyst | `fokt_demo_1` | Starts the triage from WXO |
| WXO Agent | `QRadar_FOKT_Demo_Triage` | Lists assigned offenses and triggers the investigation |
| MCP Server | `qradar-mcp-server` | Executes the investigation workflow |
| Handoff Target | `fokt_demo_2` | Receives lower-risk offenses |
| Escalation Target | `fokt` | Receives critical offenses |

---

## Implemented MCP Action

The key backend action is:

```text
investigate_offense(offense_id)
```

This action performs the following steps:

1. Read offense details from QRadar
2. Resolve source IP addresses from the offense
3. Query AbuseIPDB for each resolved source IP
4. Query GreyNoise for each resolved source IP
5. Write a dedicated AbuseIPDB note into QRadar
6. Write a dedicated GreyNoise note into QRadar
7. Write a final triage summary note into QRadar
8. Evaluate whether the findings are critical
9. If critical:
   - set severity to `9`
   - assign offense to `fokt`
10. If not critical:
   - set severity to `5`
   - assign offense to `fokt_demo_2`

Critical findings are determined from the threat-intelligence results:

- AbuseIPDB score `>= 75`
- GreyNoise classification indicating malicious or suspicious activity

---

## Notes Written Back to QRadar

The MCP workflow adds three distinct notes:

### 1. AbuseIPDB Note

Contains:

- offense ID
- source IPs reviewed
- AbuseIPDB score
- report count
- country
- ISP
- short assessment

### 2. GreyNoise Note

Contains:

- offense ID
- source IPs reviewed
- classification
- noise / riot values
- short assessment

### 3. Final Triage Summary Note

Contains:

- offense ID
- offense description
- source IPs
- overall assessment
- whether critical findings are present
- short justification
- action taken

---

## Demo Flow

```text
Open offense already assigned to fokt_demo_1
        │
        ▼
fokt_demo_1 opens WXO
        │
        ▼
Prompt: "Show offenses assigned to fokt_demo_1"
        │
        ▼
Prompt: "Investigate the latest assigned offense"
        │
        ▼
QRadar_FOKT_Demo_Triage calls investigate_offense(offense_id)
        │
        ▼
MCP server enriches and writes notes into QRadar
        │
        ▼
Decision:
  - No critical findings -> severity 5, assign to fokt_demo_2
  - Critical findings -> severity 9, assign to fokt
```

---

## Architecture Summary

The implementation uses one MCP server exposed through one ngrok URL.

### Components

- WXO SaaS
- WXO agent: `QRadar_FOKT_Demo_Triage`
- MCP toolkit: `qradar-toolkit`
- local MCP server: `qradar-mcp-server`
- QRadar reachable through VPN
- AbuseIPDB API
- GreyNoise API

### Authentication

- WXO -> MCP: Bearer token using `MCP_API_KEY`
- MCP -> QRadar: Basic Auth using `QRADAR_USERNAME` and `QRADAR_PASSWORD`
- MCP -> AbuseIPDB: `ABUSEIPDB_API_KEY`
- MCP -> GreyNoise: `GREYNOISE_API_KEY`

---

## Suggested Demo Prompts

Use these prompts in WXO:

- `Show offenses assigned to fokt_demo_1`
- `Investigate the latest assigned offense`
- `Investigate offense 15430`

---

## Expected Outcome

At the end of the demo:

- the offense has new structured notes in QRadar
- the offense severity has changed to `5` or `9`
- the offense has been reassigned to `fokt_demo_2` or `fokt`
- the analyst only interacted with one WXO agent and one simple investigation command

---

## Presentation Summary

This demo illustrates an analyst-facing triage workflow built on watsonx Orchestrate and QRadar. The analyst works through a conversational WXO interface, while a single MCP action performs the backend investigation, writes auditable notes into QRadar, and automatically reprioritizes and reassigns the offense based on threat-intelligence findings.
