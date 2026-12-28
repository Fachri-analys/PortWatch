"""MITRE ATT&CK Reference Mapping.

Purpose
-------
Provide a small, honest reference table linking PortWatch finding types to
MITRE ATT&CK techniques, used only to annotate findings that already have
supporting evidence -- never to assign a technique speculatively.

This is a static reference, not a live API client (no network dependency
required to show well-known, stable technique IDs/names).
"""
from __future__ import annotations

from typing import Any

MITRE_REFERENCE: dict[str, str] = {
    "T1200": "Hardware Additions",
    "T1091": "Replication Through Removable Media",
    "T1052": "Exfiltration Over Physical Medium",
    "T1052.001": "Exfiltration Over Physical Medium: Exfiltration over USB",
    "T1056.001": "Input Capture: Keylogging",
    "T1547": "Boot or Logon Autostart Execution",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1548.002": "Abuse Elevation Control Mechanism: Bypass User Account Control",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1557": "Adversary-in-the-Middle",
}

# Links a PortWatch finding/control category (by module name or control
# category string) to the techniques most relevant to it, so callers can
# suggest -- never assign automatically -- candidate technique IDs. This is
# a convenience lookup only; a Finding's mitre_techniques list still has to
# be populated deliberately by the module that found supporting evidence.
RELEVANT_TECHNIQUES_BY_CONTEXT: dict[str, list[str]] = {
    "hid_assessment": ["T1200", "T1091", "T1056.001"],
    "usb_recon": ["T1200", "T1052.001"],
    "uac": ["T1548.002"],
    "smbv1": ["T1021.002"],
    "rdp": ["T1021.001"],
    "firewall": ["T1562.004"],
    "wdigest": ["T1003.001"],
}


def describe(technique_id: str) -> str:
    base_id = technique_id.split(" ")[0]
    return MITRE_REFERENCE.get(base_id, "Unknown technique (not in local reference table)")


def is_known(technique_id: str) -> bool:
    return technique_id.split(" ")[0] in MITRE_REFERENCE


def suggest_for_context(context_key: str) -> list[str]:
    """Returns candidate technique IDs for a given context key (module name
    or control keyword). Returns an empty list for an unknown context --
    callers must still attach only techniques actually supported by their
    own evidence, not blindly adopt every suggestion."""
    return list(RELEVANT_TECHNIQUES_BY_CONTEXT.get(context_key, []))


# ============================================================================
# Phase 3 Automated Threat Intelligence & Navigator Mapping
# ============================================================================

TECHNIQUE_DETAILS: dict[str, dict[str, Any]] = {
    "T1200": {
        "technique_id": "T1200",
        "technique_name": "Hardware Additions",
        "tactic": "Initial Access",
        "sub_techniques": [],
        "platforms": ["Windows", "Linux", "macOS"],
        "data_sources": ["Drive: Drive Access", "Device: Device Registration"],
        "detection_guidance": "Monitor Windows PnP events (Event ID 20001, 20003) and newly bound driver services (USBSTOR, HidUsb).",
    },
    "T1091": {
        "technique_id": "T1091",
        "technique_name": "Replication Through Removable Media",
        "tactic": "Lateral Movement / Initial Access",
        "sub_techniques": [],
        "platforms": ["Windows", "Linux"],
        "data_sources": ["File: File Creation", "Process: Process Creation"],
        "detection_guidance": "Monitor autorun registry keys, USB storage mount events, and execution from removable drive letters.",
    },
    "T1056.001": {
        "technique_id": "T1056.001",
        "technique_name": "Input Capture: Keylogging",
        "tactic": "Credential Access / Collection",
        "sub_techniques": [],
        "platforms": ["Windows", "Linux", "macOS"],
        "data_sources": ["Driver: Driver Load", "Device: Device Registration"],
        "detection_guidance": "Detect unexpected virtual or composite keyboard descriptors injecting keystrokes exceeding human typing velocity.",
    },
    "T1052.001": {
        "technique_id": "T1052.001",
        "technique_name": "Exfiltration Over Physical Medium: Exfiltration over USB",
        "tactic": "Exfiltration",
        "sub_techniques": [],
        "platforms": ["Windows", "Linux", "macOS"],
        "data_sources": ["File: File Access", "Command: Command Execution"],
        "detection_guidance": "Audit high-volume file copy operations directed to removable drive mount points.",
    },
}


def auto_map_findings(findings: list[Any]) -> list[dict[str, Any]]:
    """Analyzes a collection of findings and generates enriched MITRE technique mappings."""
    mappings: list[dict[str, Any]] = []

    for f in findings:
        tech_list = getattr(f, "mitre_techniques", []) or []
        for raw_tech in tech_list:
            base_id = raw_tech.split(" ")[0].strip()
            details = TECHNIQUE_DETAILS.get(base_id, {
                "technique_id": base_id,
                "technique_name": describe(base_id),
                "tactic": "Unknown / Cross-Tactic",
                "sub_techniques": [],
                "platforms": ["Windows"],
                "data_sources": [getattr(f, "data_source", "Unknown")],
                "detection_guidance": "Review system baseline and security event logs.",
            })

            mappings.append({
                "technique_id": base_id,
                "technique_name": details.get("technique_name"),
                "tactic": details.get("tactic"),
                "finding_id": getattr(f, "finding_id", "F-UNKNOWN"),
                "finding_title": getattr(f, "title", ""),
                "risk_level": getattr(f, "risk_level", "Unknown"),
                "confidence": getattr(f, "confidence", "Unknown"),
                "evidence_summary": getattr(f, "evidence", []),
                "detection_guidance": details.get("detection_guidance"),
            })

    return mappings


def generate_attack_navigator_layer(findings: list[Any], layer_name: str = "PortWatch Physical Assessment") -> dict[str, Any]:
    """Generates an ATT&CK Navigator JSON layer file for graphical visualization."""
    technique_scores: dict[str, float] = {}

    for f in findings:
        tech_list = getattr(f, "mitre_techniques", []) or []
        risk = getattr(f, "risk_level", None)
        # Assign numeric score based on risk
        score = 25.0
        if hasattr(risk, "value"):
            val = risk.value.lower()
            if val == "critical":
                score = 100.0
            elif val == "high":
                score = 75.0
            elif val == "medium":
                score = 50.0

        for raw_tech in tech_list:
            base_id = raw_tech.split(" ")[0].strip()
            technique_scores[base_id] = max(technique_scores.get(base_id, 0.0), score)

    techniques_json = [
        {
            "techniqueID": tid,
            "score": score,
            "color": "#dc2626" if score >= 75 else ("#d97706" if score >= 50 else "#2563eb"),
            "comment": f"Identified by PortWatch physical security audit ({int(score)}% confidence/risk)",
            "enabled": True,
        }
        for tid, score in technique_scores.items()
    ]

    return {
        "name": layer_name,
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "PortWatch Hardware, USB & HID Physical Risk Layer",
        "techniques": techniques_json,
        "gradient": {
            "colors": ["#2563eb", "#d97706", "#dc2626"],
            "minValue": 0,
            "maxValue": 100,
        },
    }
