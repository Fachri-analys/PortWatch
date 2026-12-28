"""USB Topology Tree & MITRE ATT&CK Matrix Visualizer.

Transforms flat USB/HID enumerated device lists into hierarchical graph nodes
(Host Controller -> Root Hub -> Port -> Device Interface) and builds an
interactive matrix data structure for the Web Dashboard.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .fingerprint import DeviceFingerprinter
from .models import RiskLevel, USBDevice


@dataclass
class TopologyNode:
    id: str
    label: str
    node_type: str  # "controller", "hub", "device", "interface"
    risk_level: str  # "Info", "Low", "Medium", "High", "Critical"
    vendor_id: Optional[str] = None
    product_id: Optional[str] = None
    is_spoofed: bool = False
    children: list[TopologyNode] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class USBTopologyBuilder:
    """Builds a hierarchical topology graph representing the physical USB bus."""

    @classmethod
    def build_tree(cls, devices: list[USBDevice]) -> dict[str, Any]:
        """Constructs a tree structure ready for D3.js or Vis.js dashboard rendering."""
        root = TopologyNode(
            id="root_controller",
            label="System USB Host Controller",
            node_type="controller",
            risk_level="Info",
            metadata={"total_devices": len(devices)},
        )

        hubs_map: dict[str, TopologyNode] = {}

        for dev in devices:
            fp = DeviceFingerprinter.fingerprint(dev)

            # Determine hub grouping (e.g. by VID or driver service)
            group_key = "Generic USB Bus Hub"
            if dev.is_hid:
                group_key = "Human Interface Device (HID) Subsystem"
            elif (dev.driver_service or "").lower() == "usbstor":
                group_key = "Mass Storage Controller Bus"

            if group_key not in hubs_map:
                hub_node = TopologyNode(
                    id=f"hub_{len(hubs_map) + 1}",
                    label=group_key,
                    node_type="hub",
                    risk_level="Info",
                )
                hubs_map[group_key] = hub_node
                root.children.append(hub_node)

            # Create device node
            dev_node = TopologyNode(
                id=dev.device_id,
                label=dev.friendly_name or f"Device {dev.vendor_id}:{dev.product_id}",
                node_type="device",
                risk_level=fp.recommended_risk.value,
                vendor_id=dev.vendor_id,
                product_id=dev.product_id,
                is_spoofed=fp.is_spoofed,
                metadata={
                    "manufacturer": dev.manufacturer,
                    "serial": dev.serial_number,
                    "driver": dev.driver_service,
                    "spoof_score": fp.spoof_score,
                    "anomalies": fp.anomalies,
                },
            )
            hubs_map[group_key].children.append(dev_node)

        return cls._node_to_dict(root)

    @classmethod
    def _node_to_dict(cls, node: TopologyNode) -> dict[str, Any]:
        return {
            "id": node.id,
            "label": node.label,
            "node_type": node.node_type,
            "risk_level": node.risk_level,
            "vendor_id": node.vendor_id,
            "product_id": node.product_id,
            "is_spoofed": node.is_spoofed,
            "metadata": node.metadata,
            "children": [cls._node_to_dict(c) for c in node.children],
        }
