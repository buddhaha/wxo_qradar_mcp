"""
QRadar MCP tools plus SOC workflow helpers.
"""

import asyncio
from typing import Any

import httpx
from mcp.types import Tool

from .client import QRadarClient
from .discovery import format_endpoint, paths_match
from .threat_intel import ThreatIntelError, check_abuseipdb, check_greynoise


TOOLS: list[Tool] = [
    Tool(
        name="qradar_get",
        description="""
Fetch data from QRadar. Use for listing or retrieving resources.

Examples:
- List offenses: endpoint="/siem/offenses"
- Get offense: endpoint="/siem/offenses/123"
- Filter: endpoint="/siem/offenses", filter="status=OPEN"
- List users: endpoint="/config/access/users"
- System info: endpoint="/system/about"
""",
        inputSchema={
            "type": "object",
            "properties": {
                "endpoint": {"type": "string", "description": "API path"},
                "filter": {"type": "string", "description": "AQL filter"},
                "fields": {"type": "string", "description": "Fields to return"},
                "range": {"type": "string", "description": "Pagination (e.g., 0-49)"},
                "qradar_host": {"type": "string", "description": "QRadar host (optional, overrides env)"},
                "qradar_token": {"type": "string", "description": "API token (optional, overrides env)"},
                "qradar_version": {"type": "string", "description": "API version override (e.g. '25.0')"},
            },
            "required": ["endpoint"]
        }
    ),
    Tool(
        name="qradar_delete",
        description="""
Delete resources from QRadar.

Examples:
- Delete from reference set: endpoint="/reference_data/sets/blocked_ips/1.2.3.4"
- Delete saved search: endpoint="/ariel/saved_searches/123"
""",
        inputSchema={
            "type": "object",
            "properties": {
                "endpoint": {"type": "string", "description": "API path with resource ID"},
                "qradar_host": {"type": "string", "description": "QRadar host (optional, overrides env)"},
                "qradar_token": {"type": "string", "description": "API token (optional, overrides env)"},
                "qradar_version": {"type": "string", "description": "API version override (e.g. '25.0')"},
            },
            "required": ["endpoint"]
        }
    ),
    Tool(
        name="qradar_discover",
        description="""
Find QRadar API endpoints and get exact schema. Use this before qradar_execute when exploring new endpoints.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "search": {"type": "string", "description": "Search term for path/description"},
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"]},
                "limit": {"type": "integer", "default": 10},
                "qradar_host": {"type": "string", "description": "QRadar host (optional, overrides env)"},
                "qradar_token": {"type": "string", "description": "API token (optional, overrides env)"},
                "qradar_version": {"type": "string", "description": "API version override (e.g. '25.0')"},
            },
            "required": ["search"]
        }
    ),
    Tool(
        name="qradar_execute",
        description="""
Execute POST/PUT/PATCH requests. Prefer exact endpoints returned by qradar_discover.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["POST", "PUT", "PATCH"]},
                "endpoint": {"type": "string", "description": "Exact path from qradar_discover"},
                "params": {"type": "object", "description": "Query parameters"},
                "body": {"type": "object", "description": "Request body (for BODY type params)"},
                "qradar_host": {"type": "string", "description": "QRadar host (optional, overrides env)"},
                "qradar_token": {"type": "string", "description": "API token (optional, overrides env)"},
                "qradar_version": {"type": "string", "description": "API version override (e.g. '25.0')"},
            },
            "required": ["method", "endpoint"]
        }
    ),
    Tool(
        name="get_offense_source_ips",
        description="""
Resolve the source IP addresses associated with a QRadar offense.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
            },
            "required": ["offense_id"]
        }
    ),
    Tool(
        name="get_offense_notes",
        description="""
Retrieve investigation and automation notes for a QRadar offense.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
                "range": {"type": "string", "description": "Pagination (e.g., 0-49)"},
            },
            "required": ["offense_id"]
        }
    ),
    Tool(
        name="add_offense_note",
        description="""
Add a note to a QRadar offense.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
                "note": {"type": "string", "description": "Note text to append"},
            },
            "required": ["offense_id", "note"]
        }
    ),
    Tool(
        name="assign_offense",
        description="""
Assign a QRadar offense to a specific user.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
                "assignee": {"type": "string", "description": "QRadar username"},
            },
            "required": ["offense_id", "assignee"]
        }
    ),
    Tool(
        name="close_offense",
        description="""
Close a QRadar offense with a closing reason and optional note.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
                "closing_reason_id": {"type": "integer", "description": "QRadar closing reason ID"},
                "note": {"type": "string", "description": "Optional closing note"},
            },
            "required": ["offense_id", "closing_reason_id"]
        }
    ),
    Tool(
        name="set_offense_severity",
        description="""
Update the severity of a QRadar offense.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
                "severity": {"type": "integer", "description": "New severity value, typically 0-10"},
            },
            "required": ["offense_id", "severity"]
        }
    ),
    Tool(
        name="investigate_offense",
        description="""
Run the full offense investigation workflow for one offense ID.

This tool:
- resolves source IPs
- checks AbuseIPDB and GreyNoise
- adds distinct offense notes
- writes a final summary
- sets severity to 5 or 9
- reassigns to fokt_demo_2 or fokt
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
            },
            "required": ["offense_id"]
        }
    ),
    Tool(
        name="search_events",
        description="""
Run an AQL query, wait for completion, and return the resulting Ariel rows.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "query_expression": {"type": "string", "description": "AQL SELECT query"},
                "poll_interval_seconds": {"type": "number", "description": "Polling interval", "default": 2},
                "timeout_seconds": {"type": "integer", "description": "How long to wait", "default": 60},
            },
            "required": ["query_expression"]
        }
    ),
    Tool(
        name="find_similar_offenses",
        description="""
Find historical offenses related to the current offense's source IPs.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "offense_id": {"type": "integer", "description": "QRadar offense ID"},
                "lookback_days": {"type": "integer", "description": "Historical search window", "default": 30},
                "limit": {"type": "integer", "description": "Maximum similar offenses to return", "default": 10},
            },
            "required": ["offense_id"]
        }
    ),
    Tool(
        name="check_ip_abuseipdb",
        description="""
Check an IP reputation in AbuseIPDB.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "ip_address": {"type": "string", "description": "IPv4 or IPv6 address"},
            },
            "required": ["ip_address"]
        }
    ),
    Tool(
        name="check_ip_greynoise",
        description="""
Check whether an IP address appears in GreyNoise Community.
""",
        inputSchema={
            "type": "object",
            "properties": {
                "ip_address": {"type": "string", "description": "IPv4 or IPv6 address"},
            },
            "required": ["ip_address"]
        }
    ),
]


async def execute_tool(client: QRadarClient, name: str, args: dict) -> dict[str, Any]:
    """Execute a tool with optional per-request QRadar credential overrides."""
    qradar_host = args.get("qradar_host")
    qradar_token = args.get("qradar_token")
    qradar_version = args.get("qradar_version")

    if qradar_host or qradar_token or qradar_version:
        client = QRadarClient(
            host=qradar_host or client.host,
            api_token=qradar_token or client.api_token,
            api_version=qradar_version or client.config.api_version,
            verify_ssl=client.verify_ssl,
            timeout=client.timeout,
        )

    if name == "qradar_get":
        return await _do_get(client, args)
    if name == "qradar_delete":
        return await _do_delete(client, args)
    if name == "qradar_discover":
        return await _do_discover(client, args)
    if name == "qradar_execute":
        return await _do_execute(client, args)
    if name == "get_offense_source_ips":
        return await _get_offense_source_ips(client, args)
    if name == "get_offense_notes":
        return await _get_offense_notes(client, args)
    if name == "add_offense_note":
        return await _add_offense_note(client, args)
    if name == "assign_offense":
        return await _assign_offense(client, args)
    if name == "close_offense":
        return await _close_offense(client, args)
    if name == "set_offense_severity":
        return await _set_offense_severity(client, args)
    if name == "investigate_offense":
        return await _investigate_offense(client, args)
    if name == "search_events":
        return await _search_events(client, args)
    if name == "find_similar_offenses":
        return await _find_similar_offenses(client, args)
    if name == "check_ip_abuseipdb":
        return await _check_ip_abuseipdb(args)
    if name == "check_ip_greynoise":
        return await _check_ip_greynoise(args)
    return {"success": False, "error": f"Unknown tool: {name}"}


async def _do_get(client: QRadarClient, args: dict) -> dict[str, Any]:
    endpoint = args.get("endpoint", "")
    if not endpoint:
        return {"success": False, "error": "endpoint is required"}

    params = {}
    if args.get("filter"):
        params["filter"] = args["filter"]
    if args.get("fields"):
        params["fields"] = args["fields"]

    return await client.request(
        method="GET",
        endpoint=endpoint,
        params=params if params else None,
        range_header=args.get("range"),
    )


async def _do_delete(client: QRadarClient, args: dict) -> dict[str, Any]:
    endpoint = args.get("endpoint", "")
    if not endpoint:
        return {"success": False, "error": "endpoint is required"}
    return await client.request(method="DELETE", endpoint=endpoint)


async def _do_discover(client: QRadarClient, args: dict) -> dict[str, Any]:
    search = args.get("search", "")
    method = args.get("method", "")
    limit = args.get("limit", 10)

    if not search:
        return {"success": False, "error": "search term is required"}

    filters = [f"(path ILIKE '%{search}%' OR summary ILIKE '%{search}%')"]
    if method:
        filters.append(f"http_method='{method}'")

    result = await client.request(
        method="GET",
        endpoint="/help/endpoints",
        params={"filter": " AND ".join(filters)},
        range_header=f"0-{limit - 1}",
    )

    if not result.get("success"):
        return result

    endpoints = result.get("data", [])
    if not endpoints:
        return {
            "success": True,
            "count": 0,
            "endpoints": [],
            "message": f"No endpoints found for search='{search}' method='{method}'.",
        }

    formatted = [format_endpoint(ep) for ep in endpoints]
    return {
        "success": True,
        "count": len(formatted),
        "endpoints": formatted,
        "instruction": "Use the exact paths above with qradar_execute.",
    }


async def _do_execute(client: QRadarClient, args: dict) -> dict[str, Any]:
    method = args.get("method", "").upper()
    endpoint = args.get("endpoint", "")
    params = args.get("params")
    body = args.get("body")

    if method not in ["POST", "PUT", "PATCH"]:
        return {"success": False, "error": "method must be POST, PUT, or PATCH"}
    if not endpoint:
        return {"success": False, "error": "endpoint is required"}

    validation_result = await _validate_endpoint(client, method, endpoint)
    if not validation_result["valid"]:
        return {
            "success": False,
            "error": f"Endpoint not found: {method} {endpoint}",
            "suggestion": validation_result.get("suggestion", "Use qradar_discover to find valid endpoints"),
            "similar_endpoints": validation_result.get("similar", []),
        }

    if validation_result.get("requires_body") and not body:
        return {
            "success": False,
            "error": "This endpoint requires a request body, not only query params.",
            "body_schema": validation_result.get("body_sample"),
            "suggestion": "Pass data in the 'body' parameter.",
        }

    return await client.request(
        method=method,
        endpoint=endpoint,
        params=params,
        body=body,
    )


async def _validate_endpoint(client: QRadarClient, method: str, endpoint: str) -> dict[str, Any]:
    parts = endpoint.rstrip("/").split("/")

    result = await client.request(
        method="GET",
        endpoint="/help/endpoints",
        params={"filter": f"path='{endpoint}' AND http_method='{method}'"},
        range_header="0-0",
    )

    if result.get("success") and result.get("data"):
        ep_data = result["data"][0]
        body_params = [p for p in ep_data.get("parameters", []) if p.get("type") == "BODY"]
        return {
            "valid": True,
            "requires_body": len(body_params) > 0 and body_params[0].get("required", False),
            "body_sample": body_params[0].get("mime_types", [{}])[0].get("sample") if body_params else None,
        }

    search_bases = []
    if len(parts) >= 3:
        search_bases.append("/".join(parts[:3]))
    if len(parts) >= 2:
        search_bases.append("/".join(parts[:2]))

    for base in search_bases:
        result = await client.request(
            method="GET",
            endpoint="/help/endpoints",
            params={"filter": f"path ILIKE '{base}%' AND http_method='{method}'"},
            range_header="0-20",
        )
        if result.get("success") and result.get("data"):
            for ep in result["data"]:
                ep_path = ep.get("path", "")
                if paths_match(ep_path, endpoint):
                    body_params = [p for p in ep.get("parameters", []) if p.get("type") == "BODY"]
                    return {
                        "valid": True,
                        "matched_pattern": ep_path,
                        "requires_body": len(body_params) > 0 and body_params[0].get("required", False),
                        "body_sample": body_params[0].get("mime_types", [{}])[0].get("sample") if body_params else None,
                    }

    result = await client.request(
        method="GET",
        endpoint="/help/endpoints",
        params={"filter": f"path ILIKE '%{parts[1] if len(parts) > 1 else endpoint}%' AND http_method='{method}'"},
        range_header="0-5",
    )

    if result.get("success") and result.get("data"):
        similar = [
            {"method": ep.get("http_method"), "path": ep.get("path"), "summary": ep.get("summary", "")}
            for ep in result["data"][:3]
        ]
        return {
            "valid": False,
            "suggestion": f"Endpoint {method} {endpoint} does not exist.",
            "similar": similar,
        }

    base_path = "/".join(parts[:-1]) if len(parts) > 1 else endpoint
    return {
        "valid": False,
        "suggestion": f"No {method} endpoints found matching '{base_path}'. Use qradar_discover to find valid endpoints.",
    }


async def _get_offense(client: QRadarClient, offense_id: int, fields: str | None = None) -> dict[str, Any]:
    params = {"fields": fields} if fields else None
    return await client.request("GET", f"/siem/offenses/{offense_id}", params=params)


async def _get_offense_source_ips(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}

    offense_result = await _get_offense(client, offense_id, fields="id,description,source_address_ids")
    if not offense_result.get("success"):
        return offense_result

    offense = offense_result.get("data", {})
    source_address_ids = offense.get("source_address_ids", []) or []
    if not source_address_ids:
        return {
            "success": True,
            "offense_id": offense_id,
            "source_ips": [],
            "message": "No source_address_ids found on offense.",
        }

    resolved = []
    for source_address_id in source_address_ids:
        address_result = await client.request("GET", f"/siem/source_addresses/{source_address_id}")
        if address_result.get("success"):
            data = address_result.get("data", {})
            resolved.append(
                {
                    "id": source_address_id,
                    "ip_address": data.get("source_ip"),
                    "data": data,
                }
            )
        else:
            resolved.append(
                {
                    "id": source_address_id,
                    "error": address_result.get("error"),
                    "detail": address_result.get("detail"),
                }
            )

    return {
        "success": True,
        "offense_id": offense_id,
        "description": offense.get("description"),
        "source_ips": resolved,
    }


async def _get_offense_notes(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}

    return await client.request(
        "GET",
        f"/siem/offenses/{offense_id}/notes",
        range_header=args.get("range"),
    )


async def _add_offense_note(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    note = (args.get("note") or "").strip()
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}
    if not note:
        return {"success": False, "error": "note is required"}

    return await client.request(
        "POST",
        f"/siem/offenses/{offense_id}/notes",
        params={"note_text": note},
    )


async def _assign_offense(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    assignee = (args.get("assignee") or "").strip()
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}
    if not assignee:
        return {"success": False, "error": "assignee is required"}

    return await client.request(
        "POST",
        f"/siem/offenses/{offense_id}",
        params={"assigned_to": assignee},
    )


async def _close_offense(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    closing_reason_id = args.get("closing_reason_id")
    note = (args.get("note") or "").strip()
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}
    if closing_reason_id is None:
        return {"success": False, "error": "closing_reason_id is required"}

    close_result = await client.request(
        "POST",
        f"/siem/offenses/{offense_id}",
        params={"status": "CLOSED", "closing_reason_id": closing_reason_id},
    )
    if not close_result.get("success") or not note:
        return close_result

    note_result = await _add_offense_note(client, {"offense_id": offense_id, "note": note})
    return {
        "success": note_result.get("success"),
        "close_result": close_result,
        "note_result": note_result,
    }


async def _set_offense_severity(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    severity = args.get("severity")
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}
    if severity is None:
        return {"success": False, "error": "severity is required"}

    try:
        severity_value = int(severity)
    except (TypeError, ValueError):
        return {"success": False, "error": "severity must be an integer"}

    if severity_value < 0 or severity_value > 10:
        return {"success": False, "error": "severity must be between 0 and 10"}

    return await client.request(
        "POST",
        f"/siem/offenses/{offense_id}",
        params={"severity": severity_value},
    )


def _abuse_is_critical(data: dict[str, Any]) -> bool:
    score = data.get("abuse_confidence_score")
    try:
        return int(score) >= 75
    except (TypeError, ValueError):
        return False


def _greynoise_is_critical(data: dict[str, Any]) -> bool:
    classification = (data.get("classification") or "").strip().lower()
    riot = bool(data.get("riot"))
    return classification in {"malicious", "suspicious"} and not riot


def _format_abuse_note(offense_id: int, ip_results: list[dict[str, Any]]) -> str:
    lines = [
        "=== ABUSEIPDB ENRICHMENT ===",
        f"Offense ID: {offense_id}",
        "Source IP Review:",
    ]

    if not ip_results:
        lines.append("- No source IPs resolved from the offense.")
        overall = "No source IP intelligence available."
    else:
        critical = False
        for result in ip_results:
            ip_address = result.get("ip_address", "unknown")
            if result.get("success"):
                data = result["data"]
                score = data.get("abuse_confidence_score", "N/A")
                reports = data.get("total_reports", "N/A")
                country = data.get("country_code", "N/A")
                isp = data.get("isp", "N/A")
                assessment = "critical reputation" if _abuse_is_critical(data) else "no critical AbuseIPDB signal"
                critical = critical or _abuse_is_critical(data)
                lines.append(
                    f"- {ip_address}: score={score}, reports={reports}, country={country}, isp={isp}, assessment={assessment}"
                )
            else:
                lines.append(f"- {ip_address}: lookup failed, assessment=unavailable")
        overall = "Critical AbuseIPDB findings present." if critical else "No critical AbuseIPDB findings."

    lines.append(f"Overall AbuseIPDB Assessment: {overall}")
    lines.append("=== END ===")
    return "\n".join(lines)


def _format_greynoise_note(offense_id: int, ip_results: list[dict[str, Any]]) -> str:
    lines = [
        "=== GREYNOISE ENRICHMENT ===",
        f"Offense ID: {offense_id}",
        "Source IP Review:",
    ]

    if not ip_results:
        lines.append("- No source IPs resolved from the offense.")
        overall = "No source IP intelligence available."
    else:
        critical = False
        for result in ip_results:
            ip_address = result.get("ip_address", "unknown")
            if result.get("success"):
                data = result["data"]
                classification = data.get("classification", "unknown")
                noise = data.get("noise", "N/A")
                riot = data.get("riot", "N/A")
                assessment = "critical reputation" if _greynoise_is_critical(data) else "no critical GreyNoise signal"
                critical = critical or _greynoise_is_critical(data)
                lines.append(
                    f"- {ip_address}: classification={classification}, noise={noise}, riot={riot}, assessment={assessment}"
                )
            else:
                lines.append(f"- {ip_address}: lookup failed, assessment=unavailable")
        overall = "Critical GreyNoise findings present." if critical else "No critical GreyNoise findings."

    lines.append(f"Overall GreyNoise Assessment: {overall}")
    lines.append("=== END ===")
    return "\n".join(lines)


def _format_summary_note(
    offense: dict[str, Any],
    source_ips: list[str],
    abuse_results: list[dict[str, Any]],
    greynoise_results: list[dict[str, Any]],
    critical: bool,
    target_severity: int,
    target_assignee: str,
) -> str:
    offense_id = offense.get("id")
    description = (offense.get("description") or "").strip().replace("\n", " ")
    source_list = ", ".join(source_ips) if source_ips else "none"

    abuse_summary = "critical" if any(r.get("success") and _abuse_is_critical(r["data"]) for r in abuse_results) else "not critical"
    greynoise_summary = "critical" if any(r.get("success") and _greynoise_is_critical(r["data"]) for r in greynoise_results) else "not critical"

    overall = "critical" if critical else "benign"
    reason = (
        "Threat intelligence indicates elevated risk and requires senior analyst attention."
        if critical
        else "Threat intelligence did not reveal critical indicators; the offense should be handed off as lower priority."
    )

    lines = [
        "=== TRIAGE SUMMARY ===",
        f"Offense ID: {offense_id}",
        f"Offense Description: {description}",
        f"Source IPs: {source_list}",
        f"Overall Assessment: {overall}",
        f"Critical Findings Present: {'yes' if critical else 'no'}",
        f"Justification: AbuseIPDB={abuse_summary}; GreyNoise={greynoise_summary}. {reason}",
        "Action Taken:",
        f"- Severity set to {target_severity}",
        f"- Reassigned to {target_assignee}",
        "=== END ===",
    ]
    return "\n".join(lines)


async def _investigate_offense(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}

    offense_result = await _get_offense(
        client,
        offense_id,
        fields="id,description,status,assigned_to,severity,magnitude,source_address_ids,offense_source,start_time,flow_count,event_count",
    )
    if not offense_result.get("success"):
        return offense_result

    offense = offense_result.get("data", {})
    source_ips_result = await _get_offense_source_ips(client, {"offense_id": offense_id})
    if not source_ips_result.get("success"):
        return source_ips_result

    resolved = source_ips_result.get("source_ips", [])
    source_ips = [item.get("ip_address") for item in resolved if item.get("ip_address")]

    abuse_results = []
    for ip_address in source_ips:
        try:
            abuse_results.append({"ip_address": ip_address, "success": True, "data": await check_abuseipdb(ip_address)})
        except Exception as e:
            abuse_results.append({"ip_address": ip_address, "success": False, "error": str(e)})

    greynoise_results = []
    for ip_address in source_ips:
        try:
            greynoise_results.append({"ip_address": ip_address, "success": True, "data": await check_greynoise(ip_address)})
        except Exception as e:
            greynoise_results.append({"ip_address": ip_address, "success": False, "error": str(e)})

    abuse_note = _format_abuse_note(offense_id, abuse_results)
    greynoise_note = _format_greynoise_note(offense_id, greynoise_results)

    critical = any(r.get("success") and _abuse_is_critical(r["data"]) for r in abuse_results) or any(
        r.get("success") and _greynoise_is_critical(r["data"]) for r in greynoise_results
    )
    target_severity = 9 if critical else 5
    target_assignee = "fokt" if critical else "fokt_demo_2"

    summary_note = _format_summary_note(
        offense=offense,
        source_ips=source_ips,
        abuse_results=abuse_results,
        greynoise_results=greynoise_results,
        critical=critical,
        target_severity=target_severity,
        target_assignee=target_assignee,
    )

    note_results = [
        await _add_offense_note(client, {"offense_id": offense_id, "note": abuse_note}),
        await _add_offense_note(client, {"offense_id": offense_id, "note": greynoise_note}),
        await _add_offense_note(client, {"offense_id": offense_id, "note": summary_note}),
    ]

    severity_result = await _set_offense_severity(
        client,
        {"offense_id": offense_id, "severity": target_severity},
    )
    assignment_result = await _assign_offense(
        client,
        {"offense_id": offense_id, "assignee": target_assignee},
    )

    return {
        "success": all(item.get("success") for item in note_results) and severity_result.get("success") and assignment_result.get("success"),
        "offense_id": offense_id,
        "critical_findings": critical,
        "target_severity": target_severity,
        "target_assignee": target_assignee,
        "source_ips": source_ips,
        "note_results": note_results,
        "severity_result": severity_result,
        "assignment_result": assignment_result,
    }


async def _search_events(client: QRadarClient, args: dict) -> dict[str, Any]:
    query_expression = (args.get("query_expression") or "").strip()
    if not query_expression:
        return {"success": False, "error": "query_expression is required"}

    poll_interval = float(args.get("poll_interval_seconds", 2))
    timeout_seconds = int(args.get("timeout_seconds", 60))

    start_result = await client.request(
        "POST",
        "/ariel/searches",
        params={"query_expression": query_expression},
    )
    if not start_result.get("success"):
        return start_result

    search = start_result.get("data", {})
    search_id = search.get("search_id")
    if not search_id:
        return {
            "success": False,
            "error": "QRadar did not return a search_id",
            "detail": search,
        }

    attempts = max(1, int(timeout_seconds / poll_interval))
    status_result = None
    for _ in range(attempts):
        await asyncio.sleep(poll_interval)
        status_result = await client.request("GET", f"/ariel/searches/{search_id}")
        if not status_result.get("success"):
            return status_result
        status = (status_result.get("data", {}) or {}).get("status", "")
        if status.upper() == "COMPLETED":
            results_result = await client.request("GET", f"/ariel/searches/{search_id}/results")
            return {
                "success": results_result.get("success", False),
                "search_id": search_id,
                "query_expression": query_expression,
                "status": status,
                "data": results_result.get("data"),
                "status_detail": status_result.get("data"),
            }
        if status.upper() in {"CANCELED", "ERROR"}:
            return {
                "success": False,
                "search_id": search_id,
                "status": status,
                "detail": status_result.get("data"),
            }

    return {
        "success": False,
        "search_id": search_id,
        "error": "Timed out waiting for Ariel search to complete",
        "status_detail": status_result.get("data") if status_result else None,
    }


async def _find_similar_offenses(client: QRadarClient, args: dict) -> dict[str, Any]:
    offense_id = args.get("offense_id")
    if offense_id is None:
        return {"success": False, "error": "offense_id is required"}

    lookback_days = int(args.get("lookback_days", 30))
    limit = int(args.get("limit", 10))

    offense_result = await _get_offense(
        client,
        offense_id,
        fields="id,description,start_time,source_address_ids,magnitude,offense_type,assigned_to,status",
    )
    if not offense_result.get("success"):
        return offense_result

    offense = offense_result.get("data", {})
    source_ips_result = await _get_offense_source_ips(client, {"offense_id": offense_id})
    if not source_ips_result.get("success"):
        return source_ips_result

    source_ips = [
        item.get("ip_address")
        for item in source_ips_result.get("source_ips", [])
        if item.get("ip_address")
    ]
    if not source_ips:
        return {
            "success": True,
            "offense_id": offense_id,
            "similar_offenses": [],
            "message": "No source IPs available to search for similar offenses.",
        }

    filter_parts = [
        f"(source_address_ids CONTAINS {item.get('id')})"
        for item in source_ips_result.get("source_ips", [])
        if item.get("id") is not None and item.get("ip_address")
    ]
    if not filter_parts:
        return {
            "success": True,
            "offense_id": offense_id,
            "source_ips": source_ips,
            "similar_offenses": [],
            "message": "Could not construct a similar-offense filter from the resolved source addresses.",
        }

    current_start = offense.get("start_time")
    if current_start:
        lookback_ms = lookback_days * 24 * 60 * 60 * 1000
        filter_parts.append(f"(start_time >= {int(current_start) - lookback_ms})")
    filter_parts.append(f"(id != {offense_id})")

    offenses_result = await client.request(
        "GET",
        "/siem/offenses",
        params={
            "filter": " AND ".join(filter_parts),
            "fields": "id,description,start_time,magnitude,offense_type,assigned_to,status,source_address_ids",
        },
        range_header=f"0-{max(limit - 1, 0)}",
    )
    if not offenses_result.get("success"):
        return {
            "success": False,
            "offense_id": offense_id,
            "source_ips": source_ips,
            "error": "Failed to query similar offenses by source address IDs.",
            "detail": offenses_result,
        }

    return {
        "success": True,
        "offense_id": offense_id,
        "source_ips": source_ips,
        "lookback_days": lookback_days,
        "current_offense": offense,
        "similar_offenses": offenses_result.get("data", []),
    }


async def _check_ip_abuseipdb(args: dict) -> dict[str, Any]:
    ip_address = (args.get("ip_address") or "").strip()
    if not ip_address:
        return {"success": False, "error": "ip_address is required"}

    try:
        return {"success": True, "data": await check_abuseipdb(ip_address)}
    except ThreatIntelError as e:
        return {"success": False, "error": str(e)}
    except httpx.HTTPStatusError as e:
        return {
            "success": False,
            "error": f"AbuseIPDB request failed with HTTP {e.response.status_code}",
            "detail": e.response.text,
        }
    except Exception as e:
        return {"success": False, "error": "Unexpected AbuseIPDB error", "detail": str(e)}


async def _check_ip_greynoise(args: dict) -> dict[str, Any]:
    ip_address = (args.get("ip_address") or "").strip()
    if not ip_address:
        return {"success": False, "error": "ip_address is required"}

    try:
        return {"success": True, "data": await check_greynoise(ip_address)}
    except ThreatIntelError as e:
        return {"success": False, "error": str(e)}
    except httpx.HTTPStatusError as e:
        return {
            "success": False,
            "error": f"GreyNoise request failed with HTTP {e.response.status_code}",
            "detail": e.response.text,
        }
    except Exception as e:
        return {"success": False, "error": "Unexpected GreyNoise error", "detail": str(e)}
