"""Syslog and Webhook Real-Time Log Streaming for PortWatch.

Enables automated, non-blocking telemetry and finding forwarding to SIEMs
(via RFC 5424 Syslog over UDP/TCP) or Incident Management channels (via Webhooks).
Designed with reliable background worker threads, queue buffering, and fail-safe exception handling.
"""
from __future__ import annotations

import json
import queue
import socket
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from .logging_setup import get_logger
from .models import Finding, RiskLevel, USBDevice

log = get_logger()


class StreamTarget(str, Enum):
    SYSLOG_UDP = "syslog_udp"
    SYSLOG_TCP = "syslog_tcp"
    WEBHOOK = "webhook"


@dataclass
class StreamConfig:
    target_type: StreamTarget
    host: str = "127.0.0.1"
    port: int = 514
    url: Optional[str] = None  # for webhook
    api_key: Optional[str] = None
    facility: int = 1  # 1 = user-level messages
    buffer_size: int = 1000
    timeout_sec: float = 3.0


@dataclass
class LogEvent:
    timestamp: str
    source_module: str
    severity: RiskLevel
    title: str
    message: str
    metadata: dict[str, Any] = field(default_factory=dict)
    event_type: str = "alert"


class SyslogFormatter:
    """Formats LogEvents according to RFC 5424 Syslog standard."""

    SEVERITY_MAP = {
        RiskLevel.CRITICAL: 2,  # Critical
        RiskLevel.HIGH: 3,      # Error
        RiskLevel.MEDIUM: 4,    # Warning
        RiskLevel.LOW: 5,       # Notice
        RiskLevel.INFO: 6,      # Informational
    }

    @classmethod
    def format_rfc5424(cls, event: LogEvent, facility: int = 1, hostname: str = "portwatch-host") -> bytes:
        severity_num = cls.SEVERITY_MAP.get(event.severity, 6)
        pri = (facility * 8) + severity_num
        timestamp = event.timestamp
        app_name = "PortWatch"
        proc_id = "-"
        msg_id = event.source_module.upper()

        structured_data = f'[portwatch@0 title="{event.title}" type="{event.event_type}"]'
        msg = f"<{pri}>1 {timestamp} {hostname} {app_name} {proc_id} {msg_id} {structured_data} {event.message}\n"
        return msg.encode("utf-8", errors="replace")


class WebhookFormatter:
    """Formats LogEvents into standard JSON payloads compatible with Slack, Teams, or SIEM HTTP inputs."""

    @classmethod
    def format_json(cls, event: LogEvent) -> dict[str, Any]:
        return {
            "timestamp": event.timestamp,
            "application": "PortWatch",
            "event_type": event.event_type,
            "severity": event.severity.value,
            "source_module": event.source_module,
            "title": event.title,
            "message": event.message,
            "metadata": event.metadata,
        }


class LogStreamer:
    """Buffered background worker that streams LogEvents to external listeners asynchronously."""

    def __init__(self, config: StreamConfig) -> None:
        self.config = config
        self._queue: queue.Queue[Optional[LogEvent]] = queue.Queue(maxsize=config.buffer_size)
        self._stop_event = threading.Event()
        self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._worker_thread.start()

    def send(self, event: LogEvent) -> bool:
        """Enqueue an event for transmission. Non-blocking; drops if buffer full."""
        try:
            self._queue.put_nowait(event)
            return True
        except queue.Full:
            log.warning("LogStreamer queue full. Dropped event: %s", event.title)
            return False

    def send_batch(self, events: list[LogEvent]) -> int:
        count = 0
        for ev in events:
            if self.send(ev):
                count += 1
        return count

    def flush(self, timeout: float = 2.0) -> None:
        """Wait until currently queued events are delivered."""
        end_time = time.time() + timeout
        while not self._queue.empty() and time.time() < end_time:
            time.sleep(0.05)

    def close(self) -> None:
        """Terminate background worker safely."""
        self._stop_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                event = self._queue.get(timeout=0.5)
                if event is None:
                    break
                self._dispatch(event)
                self._queue.task_done()
            except queue.Empty:
                continue
            except Exception as exc:
                log.warning("LogStreamer worker error: %s", exc)

    def _dispatch(self, event: LogEvent) -> None:
        try:
            if self.config.target_type == StreamTarget.SYSLOG_UDP:
                self._send_syslog_udp(event)
            elif self.config.target_type == StreamTarget.SYSLOG_TCP:
                self._send_syslog_tcp(event)
            elif self.config.target_type == StreamTarget.WEBHOOK:
                self._send_webhook(event)
        except Exception as exc:
            log.warning("Failed to stream event '%s' via %s: %s", event.title, self.config.target_type, exc)

    def _send_syslog_udp(self, event: LogEvent) -> None:
        payload = SyslogFormatter.format_rfc5424(event, facility=self.config.facility)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.config.timeout_sec)
            sock.sendto(payload, (self.config.host, self.config.port))

    def _send_syslog_tcp(self, event: LogEvent) -> None:
        payload = SyslogFormatter.format_rfc5424(event, facility=self.config.facility)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.config.timeout_sec)
            sock.connect((self.config.host, self.config.port))
            sock.sendall(payload)

    def _send_webhook(self, event: LogEvent) -> None:
        if not self.config.url:
            return
        payload_data = WebhookFormatter.format_json(event)
        raw_body = json.dumps(payload_data).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        req = urllib.request.Request(self.config.url, data=raw_body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.config.timeout_sec) as resp:
            _ = resp.read()


class AlertManager:
    """Unified alerting engine routing security events to configured streamers."""

    def __init__(self, streamers: Optional[list[LogStreamer]] = None) -> None:
        self.streamers = streamers or []

    def add_streamer(self, streamer: LogStreamer) -> None:
        self.streamers.append(streamer)

    def broadcast(self, event: LogEvent) -> None:
        for s in self.streamers:
            s.send(event)

    def alert_finding(self, finding: Finding) -> None:
        """Broadcast a security finding to SIEM/Webhooks."""
        event = LogEvent(
            timestamp=finding.timestamp or datetime.now(timezone.utc).isoformat(),
            source_module=finding.module,
            severity=finding.risk_level,
            title=finding.title,
            message=finding.description,
            event_type="finding",
            metadata={
                "finding_id": finding.finding_id,
                "mitre": finding.mitre_techniques,
                "affected": finding.affected_object,
                "confidence": finding.confidence.value,
            },
        )
        self.broadcast(event)

    def alert_device_change(self, device: USBDevice, change_type: str = "connected") -> None:
        """Broadcast a USB physical connection/removal event."""
        event = LogEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_module="usb_recon",
            severity=RiskLevel.MEDIUM if device.is_hid else RiskLevel.INFO,
            title=f"USB Device {change_type.capitalize()}: {device.friendly_name or 'Unknown'}",
            message=f"Device VID:{device.vendor_id} PID:{device.product_id} serial '{device.serial_number}' detected.",
            event_type="device_change",
            metadata={
                "device_id": device.device_id,
                "is_hid": device.is_hid,
                "vendor_id": device.vendor_id,
                "product_id": device.product_id,
                "change_type": change_type,
            },
        )
        self.broadcast(event)
