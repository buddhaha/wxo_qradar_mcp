"""
QRadar MCP Server Configuration

Centralized environment variable loading with validation.
Supports two auth modes (priority order):
  1. SEC token — QRADAR_API_TOKEN env var
  2. Basic auth — QRADAR_USERNAME + QRADAR_PASSWORD env vars
"""

import os
import logging
from typing import Optional

logger = logging.getLogger("qradar-mcp")


class QRadarConfig:
    """Load and validate QRadar configuration from environment variables."""

    def __init__(
        self,
        host: Optional[str] = None,
        api_token: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        api_version: str = "20.0",
        verify_ssl: Optional[bool] = None,
        timeout: float = 120.0,
    ):
        # Priority: Constructor args > Environment variables
        self.host = (host or os.environ.get("QRADAR_HOST", "")).rstrip("/")
        self.api_token = api_token or os.environ.get("QRADAR_API_TOKEN", "")
        self.username = username or os.environ.get("QRADAR_USERNAME", "")
        self.password = password or os.environ.get("QRADAR_PASSWORD", "")
        self.api_version = api_version if api_version != "20.0" else os.environ.get("QRADAR_API_VERSION", "20.0")
        self.timeout = timeout

        # SSL verification: Check env var, default to False for self-signed certs
        if verify_ssl is None:
            ssl_env = os.environ.get("QRADAR_VERIFY_SSL", "false").lower()
            self.verify_ssl = ssl_env in ("true", "1", "yes")
        else:
            self.verify_ssl = verify_ssl

        # Validate required credentials
        if not self.host:
            logger.warning("No QRADAR_HOST provided - must be passed in tool arguments")

        if not self.api_token and not (self.username and self.password):
            logger.warning("No QRadar credentials provided - set QRADAR_API_TOKEN or QRADAR_USERNAME+QRADAR_PASSWORD")

        # Log configuration at startup
        if self.host and (self.api_token or (self.username and self.password)):
            auth_mode = "SEC token" if self.api_token else f"Basic auth (user: {self.username})"
            logger.info("QRadar MCP Client initialized")
            logger.info(f"  Host: {self.host}")
            logger.info(f"  Auth: {auth_mode}")
            logger.info(f"  SSL Verification: {self.verify_ssl}")
            logger.info(f"  API Version: {self.api_version}")

    @property
    def is_configured(self) -> bool:
        return bool(self.host and (self.api_token or (self.username and self.password)))

    @property
    def base_url(self) -> str:
        return f"{self.host}/api" if self.host else ""

    @property
    def headers(self) -> dict:
        from .auth import QRadarAuth
        return QRadarAuth(
            api_token=self.api_token,
            username=self.username,
            password=self.password,
            api_version=self.api_version,
        ).get_headers()
