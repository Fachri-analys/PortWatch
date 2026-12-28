"""Two-Way Incident Ticketing & SOAR Connector (Jira / ServiceNow / Generic REST).

Automatically opens incident tickets when PortWatch Blast-Radius Score or
high/critical findings exceed policy thresholds, and closes/resolves tickets
once remediation or device isolation is confirmed.
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from .logging_setup import get_logger
from .models import Finding

log = get_logger()


@dataclass
class TicketRecord:
    ticket_id: str
    status: str
    summary: str
    created_at: str
    target_url: str = ""
    closed_at: Optional[str] = None


class TicketConnector:
    """Lightweight REST ticketing/SOAR client with safe offline fallback."""

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        api_token: Optional[str] = None,
        *,
        timeout_sec: float = 4.0,
    ) -> None:
        self.endpoint_url = (endpoint_url or os.getenv("PORTWATCH_TICKET_URL", "")).strip()
        self.api_token = (api_token or os.getenv("PORTWATCH_TICKET_TOKEN", "")).strip()
        self.timeout_sec = timeout_sec
        self.local_tickets: dict[str, TicketRecord] = {}

    def _send(self, url: str, method: str, payload: dict[str, Any]) -> Optional[dict[str, Any]]:
        if not url:
            return None
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            log.warning("TicketConnector: Rejected non-HTTP(S) URL: %s", url)
            return None
        headers = {"Content-Type": "application/json"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {"status": "ok"}
        except Exception as exc:
            log.warning("TicketConnector: %s %s failed: %s", method, url, exc)
            return None

    def create_incident_ticket(
        self,
        hostname: str,
        blast_score: int,
        findings: list[Finding],
        playbook: Optional[dict[str, Any]] = None,
    ) -> TicketRecord:
        """Open a SOC incident ticket with evidence and containment playbook."""
        summary = f"[PortWatch] USB/HID Incident on {hostname} (Blast-Radius {blast_score}/100)"
        payload = {
            "action": "create_incident",
            "hostname": hostname,
            "blast_radius_score": blast_score,
            "summary": summary,
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "title": f.title,
                    "risk_level": f.risk_level.value,
                    "affected_object": f.affected_object,
                    "mitre": f.mitre_techniques,
                    "verify_command": f.verify_command,
                }
                for f in findings
            ],
            "playbook": playbook or {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        remote = self._send(self.endpoint_url, "POST", payload)
        ticket_id = str((remote or {}).get("ticket_id") or f"INC-{len(self.local_tickets) + 1:04d}")
        rec = TicketRecord(
            ticket_id=ticket_id,
            status="open",
            summary=summary,
            created_at=datetime.now(timezone.utc).isoformat(),
            target_url=self.endpoint_url,
        )
        self.local_tickets[ticket_id] = rec
        return rec

    def close_incident_ticket(self, ticket_id: str, resolution: str = "Device isolated & policy enforced") -> bool:
        """Close an open incident ticket after remediation."""
        rec = self.local_tickets.get(ticket_id)
        if not rec:
            return False
        rec.status = "closed"
        rec.closed_at = datetime.now(timezone.utc).isoformat()
        if self.endpoint_url:
            close_url = f"{self.endpoint_url.rstrip('/')}/{ticket_id}/close"
            self._send(close_url, "POST", {"ticket_id": ticket_id, "resolution": resolution})
        return True
