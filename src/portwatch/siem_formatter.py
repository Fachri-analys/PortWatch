"""Enterprise SIEM Formatter for PortWatch (ECS & Splunk CIM).

Translates internal PortWatch telemetry, findings, and hardware alerts into:
1. Elastic Common Schema (ECS 8.x) format for Elasticsearch / Logstash / Kibana.
2. Splunk Common Information Model (CIM) for Splunk Enterprise Security (ES).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from .models import Finding, RiskLevel, USBDevice


class SIEMFormatter:
    """Standardizes security events for enterprise SOC & SIEM ingestion."""

    @classmethod
    def to_elastic_common_schema(
        cls,
        event_name: str,
        message: str,
        severity_label: str = "medium",
        hostname: str = "portwatch-endpoint",
        device: Optional[USBDevice] = None,
        finding: Optional[Finding] = None,
        extra_fields: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Convert security event to official Elastic Common Schema (ECS) standard."""
        now = datetime.now(timezone.utc).isoformat()
        ecs: dict[str, Any] = {
            "@timestamp": now,
            "ecs": {"version": "8.11.0"},
            "event": {
                "kind": "alert",
                "category": ["endpoint", "configuration"],
                "type": ["info"],
                "module": "portwatch",
                "action": event_name,
                "severity": cls._risk_to_numeric(severity_label),
            },
            "host": {
                "name": hostname,
                "hostname": hostname,
            },
            "message": message,
        }

        if device:
            ecs["device"] = {
                "id": device.device_id,
                "model": {"name": device.friendly_name or "Unknown"},
                "vendor": {"name": device.manufacturer or "Unknown"},
            }
            ecs["usb"] = {
                "vendor_id": device.vendor_id,
                "product_id": device.product_id,
                "serial": device.serial_number,
                "class": device.device_class,
                "driver": device.driver_service,
                "is_hid": device.is_hid,
            }

        if finding:
            ecs["vulnerability"] = {
                "id": finding.finding_id,
                "name": finding.title,
                "description": finding.description,
                "severity": finding.risk_level.value.lower(),
                "recommendation": finding.recommendation,
            }
            if finding.mitre_techniques:
                ecs["threat"] = {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"name": "Initial Access"},
                    "technique": [{"id": t.split(" ")[0]} for t in finding.mitre_techniques],
                }

        if extra_fields:
            ecs["portwatch"] = extra_fields

        return ecs

    @classmethod
    def to_splunk_cim(
        cls,
        action: str,
        hostname: str,
        severity: str,
        device_id: str,
        vendor_id: Optional[str] = None,
        product_id: Optional[str] = None,
        signature: str = "",
    ) -> dict[str, Any]:
        """Convert security event to Splunk Common Information Model (Endpoint Data Model)."""
        now = datetime.now(timezone.utc).isoformat()
        return {
            "time": now,
            "tag": ["endpoint", "change", "usb"],
            "action": action,
            "dvc_nt_host": hostname,
            "severity": severity.lower(),
            "vendor_product": "PortWatch Endpoint Defense",
            "signature": signature or action,
            "object_id": device_id,
            "vendor_id": vendor_id or "unknown",
            "product_id": product_id or "unknown",
        }

    @staticmethod
    def _risk_to_numeric(risk_label: str) -> int:
        mapping = {
            "info": 1,
            "low": 3,
            "medium": 5,
            "high": 8,
            "critical": 10,
        }
        return mapping.get(risk_label.lower(), 5)
