"""
QRadar Authentication

Supports two modes (priority order):
  1. SEC token  — Authorization via "SEC: <token>" header
  2. Basic auth — Authorization via "Authorization: Basic base64(user:pass)" header
"""

import base64
import logging
from typing import Optional

logger = logging.getLogger("qradar-mcp")


class QRadarAuth:
    """Manage QRadar API authentication (SEC token or Basic auth)."""

    def __init__(
        self,
        api_token: str = "",
        username: str = "",
        password: str = "",
        api_version: str = "20.0",
    ):
        self.api_token = api_token
        self.username = username
        self.password = password
        self.api_version = api_version

    def get_headers(self) -> dict:
        """Return authentication headers for QRadar API requests."""
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Version": self.api_version,
        }
        if self.api_token:
            headers["SEC"] = self.api_token
        elif self.username and self.password:
            credentials = base64.b64encode(
                f"{self.username}:{self.password}".encode()
            ).decode()
            headers["Authorization"] = f"Basic {credentials}"
        return headers

    @property
    def is_configured(self) -> bool:
        """Check if any authentication credentials are available."""
        return bool(self.api_token or (self.username and self.password))
