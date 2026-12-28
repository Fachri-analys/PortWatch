"""PortWatch Headless Endpoint Fleet Agent.

A lightweight background daemon designed for silent enterprise deployment
across thousands of Windows endpoints via Microsoft Intune, SCCM, or GPO.

Key Responsibilities:
- Zero local UI/dashboard overhead (< 30 MB RAM footprint).
- Continuous USB PnP monitoring via USBDeviceWatcher.
- Automated anomaly fingerprinting and keystroke velocity inspection.
- Secure periodic heartbeat beaconing to PortWatch Central Controller.
- Dynamic remote policy & allowlist synchronization.
- Optional active defense execution based on central policy.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import platform
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .active_defense import ActiveDefenseManager, QuarantineRecord
from .device_watcher import USBDeviceWatcher
from .exfiltration_analysis import COVERT_CHANNEL_SERVICES, STORAGE_SERVICES, analyze_suspicious_exfiltration
from .fingerprint import DeviceFingerprinter, FingerprintResult
from .keystroke_shield import KeystrokeMetrics, KeystrokeShield
from .logging_setup import get_logger
from .models import USBDevice
from .paths import get_runtime_dir
from .service import PortWatchService

log = get_logger()


def _detect_lan_ip(controller_url: str) -> str:
    """Detect local outbound LAN IP toward controller_url, with safe fallback."""
    try:
        parsed = urllib.parse.urlparse(controller_url)
        target_host = parsed.hostname or "127.0.0.1"
        target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if target_host not in ("127.0.0.1", "localhost", "::1"):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target_host, target_port))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip:
            return ip
    except Exception:
        pass
    return "127.0.0.1"


@dataclass
class AgentConfig:
    controller_url: str = "http://127.0.0.1:8000"
    enrollment_token: str = "DEFAULT_CORP_ENROLL_TOKEN"
    agent_id: str = field(default_factory=lambda: f"PW-AGENT-{uuid.uuid4().hex[:12].upper()}")
    heartbeat_interval_sec: float = 30.0
    auto_quarantine: bool = False
    hostname: str = field(default_factory=platform.node)
    os_info: str = field(default_factory=lambda: f"{platform.system()} {platform.release()}")
    ip_address: str = field(default_factory=lambda: socket.gethostbyname(socket.gethostname()) if sys.platform == "win32" else "127.0.0.1")
    ca_cert: Optional[str] = None
    offline_queue_path: Optional[str] = None


class PortWatchFleetAgent:
    """Enterprise endpoint daemon communicating with PortWatch Central Controller."""

    def __init__(self, config: Optional[AgentConfig] = None) -> None:
        self.config = config or AgentConfig()
        if not self.config.ip_address or self.config.ip_address.startswith("127."):
            self.config.ip_address = _detect_lan_ip(self.config.controller_url)
        self.allowlist: list[str] = []
        self._stop_event = threading.Event()
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._active_jobs: set[str] = set()
        self._jobs_lock = threading.Lock()
        self._queue_lock = threading.Lock()
        self._queue_file = Path(self.config.offline_queue_path) if self.config.offline_queue_path else (
            get_runtime_dir() / "logs" / f"offline_queue_{self.config.agent_id}.jsonl"
        )

        # Integrated local defensive components
        self.defense_mgr = ActiveDefenseManager(
            dry_run=not self.config.auto_quarantine,
            notify_user=self.config.auto_quarantine,
        )
        self.keystroke_shield = KeystrokeShield(on_injection_detected=self._handle_keystroke_injection)
        self.device_watcher = USBDeviceWatcher(
            poll_interval_sec=2.0,
            on_device_arrived=self._handle_device_arrived,
            on_device_removed=self._handle_device_removed,
        )
        self.is_enrolled = False

    def start(self) -> None:
        """Start agent: enroll with server, start device watcher, and launch heartbeat."""
        log.info("PortWatchFleetAgent starting on host '%s' (Agent ID: %s)...", self.config.hostname, self.config.agent_id)
        self._stop_event.clear()

        # 1. Self-register / Enroll with Central Controller
        self.enroll()

        # 2. Start hardware arrival watcher
        self.device_watcher.start()

        # 3. Start background heartbeat worker
        self._heartbeat_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self._heartbeat_thread.start()
        log.info("PortWatchFleetAgent: Operational and monitoring endpoints.")

    def stop(self) -> None:
        """Gracefully shut down background workers."""
        self._stop_event.set()
        self.device_watcher.stop()
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=1.0)
        log.info("PortWatchFleetAgent: Stopped.")

    def enroll(self) -> bool:
        """Register endpoint identity and initial metadata with Central Controller."""
        payload = {
            "agent_id": self.config.agent_id,
            "hostname": self.config.hostname,
            "os_info": self.config.os_info,
            "ip_address": self.config.ip_address,
            "enrollment_token": self.config.enrollment_token,
            "version": "1.0.0",
        }
        res = self._post_json(f"{self.config.controller_url}/api/fleet/enroll", payload)
        if res and res.get("status") == "success":
            self.is_enrolled = True
            log.info("PortWatchFleetAgent: Successfully enrolled with Central Controller.")
            # Update initial policy if provided
            policy = res.get("policy", {})
            self._apply_server_policy(policy)
            return True

        log.warning("PortWatchFleetAgent: Enrollment failed or controller offline. Operating in autonomous local mode.")
        return False

    def send_heartbeat(self) -> dict[str, Any]:
        """Transmit health check and retrieve latest centralized policy."""
        observed_pairs = sorted({
            f"{d.vendor_id}:{d.product_id}".upper()
            for d in self.device_watcher._known_devices.values()
            if getattr(d, "vendor_id", None) and getattr(d, "product_id", None)
        })
        payload = {
            "agent_id": self.config.agent_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "healthy",
            "active_devices_count": len(self.device_watcher._known_devices),
            "quarantined_count": len(self.defense_mgr.quarantine_history),
            "observed_vid_pids": observed_pairs,
        }
        res = self._post_json(f"{self.config.controller_url}/api/fleet/heartbeat", payload)
        if res:
            self._flush_offline_queue()
            if "policy" in res:
                self._apply_server_policy(res["policy"])
            for job in res.get("pending_jobs", []):
                job_id = job.get("job_id")
                if not job_id:
                    continue
                with self._jobs_lock:
                    if job_id in self._active_jobs:
                        continue
                    self._active_jobs.add(job_id)
                t = threading.Thread(target=self._execute_scan_job, args=(job,), daemon=True)
                t.start()
        return res or {}

    def _verify_job_signature(self, job: dict[str, Any]) -> bool:
        sig = job.get("signature")
        if not sig:
            return True  # backward-compatible if controller omits signature
        job_id = str(job.get("job_id", ""))
        scan_types = list(job.get("scan_types") or [])
        msg = f"{job_id}:{self.config.agent_id}:{','.join(scan_types)}".encode("utf-8")
        expected = hmac.new(self.config.enrollment_token.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, str(sig))

    def _execute_scan_job(self, job: dict[str, Any]) -> None:
        """Execute a dispatched PortWatch assessment locally and save results on this host."""
        job_id = str(job.get("job_id", "UNKNOWN"))
        if not self._verify_job_signature(job):
            log.warning("FleetAgent: Menolak job %s karena signature HMAC tidak valid.", job_id)
            with self._jobs_lock:
                self._active_jobs.discard(job_id)
            return
        scan_types = list(job.get("scan_types") or ["usb_recon", "hid_assessment", "security_controls", "event_investigation"])
        export_reports = bool(job.get("export_reports", True))
        use_mock = bool(job.get("use_mock", False))
        job_logs: list[str] = []

        def _record(level: str, msg: str) -> None:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            line = f"[{ts}][{level}][{self.config.hostname} / {self.config.ip_address}][{job_id}] {msg}"
            job_logs.append(line)
            if level == "ERROR":
                log.error(line)
            else:
                log.info(line)

        try:
            _record("INFO", f"Memulai assessment lokal (scans={', '.join(scan_types)}, mock={use_mock}).")
            svc = PortWatchService(
                use_mock=use_mock,
                engagement_name=f"Fleet-{self.config.hostname}",
                operator=f"FleetAgent-{self.config.ip_address}",
            )

            if "usb_recon" in scan_types:
                devs = svc.run_usb_recon(allowlist=self.allowlist or None, use_mock=use_mock)
                _record("INFO", f"[1/4] USB Recon selesai: {len(devs)} perangkat terdeteksi.")

            if "hid_assessment" in scan_types:
                findings = svc.run_hid_assessment()
                _record("INFO", f"[2/4] HID Assessment selesai: {len(findings)} temuan tercatat.")

            if "security_controls" in scan_types:
                controls = svc.run_control_validation()
                _record("INFO", f"[3/5] Control Validation selesai: {len(controls)} kontrol diperiksa.")

            if "exfiltration_analysis" in scan_types or "usb_recon" in scan_types:
                exfil_findings = svc.run_exfiltration_analysis()
                lvl = "WARNING" if exfil_findings else "INFO"
                _record(lvl, f"[4/5] Analisis Eksfiltrasi & Aktivitas Mencurigakan: {len(exfil_findings)} temuan.")
                for ef in exfil_findings:
                    _record("WARNING", f"  -> [{ef.risk_level.value.upper()}] {ef.title}")

            if "event_investigation" in scan_types:
                events = svc.run_event_investigation(max_records=50, usb_only=True)
                _record("INFO", f"[5/5] Event Investigation selesai: {len(events)} event USB/HID.")

            svc.save_session_to_db()
            _record("INFO", "Hasil sesi disimpan ke database lokal portwatch.db.")

            saved_artifacts: list[str] = []
            if export_reports:
                artifacts = svc.generate_all_reports()
                saved_artifacts = [p for p in artifacts.values() if p]
                _record("INFO", f"Laporan lokal tersimpan di: {svc.output_dir} ({len(saved_artifacts)} artefak).")

            summary = svc.get_session_summary()
            summary["output_dir"] = str(svc.output_dir)

            self._post_json(
                f"{self.config.controller_url}/api/fleet/jobs/{job_id}/complete",
                {
                    "agent_id": self.config.agent_id,
                    "status": "completed",
                    "result_summary": summary,
                    "saved_artifacts": saved_artifacts,
                    "logs": job_logs,
                },
            )
            _record("INFO", "Status selesai dan ringkasan berhasil dikirim ke Central Controller.")
        except Exception as exc:
            _record("ERROR", f"Gagal menjalankan assessment lokal: {exc}")
            self._post_json(
                f"{self.config.controller_url}/api/fleet/jobs/{job_id}/complete",
                {
                    "agent_id": self.config.agent_id,
                    "status": "failed",
                    "saved_artifacts": [],
                    "logs": job_logs,
                    "error": str(exc),
                },
            )
        finally:
            with self._jobs_lock:
                self._active_jobs.discard(job_id)

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.send_heartbeat()
            except Exception as exc:
                log.warning("Heartbeat beacon failed: %s", exc)

            # Sleep with interruptible check
            step = 0.5
            total = 0.0
            while total < self.config.heartbeat_interval_sec and not self._stop_event.is_set():
                time.sleep(step)
                total += step

    def _handle_device_arrived(self, device: USBDevice) -> None:
        """Immediate event handler triggered upon physical device insertion."""
        log.info("FleetAgent: Hardware arrival event detected: %s (%s)", device.friendly_name, device.device_id)

        # 1. Fingerprint device
        fp = DeviceFingerprinter.fingerprint(device)

        # 2. Check and enforce quarantine if configured
        quarantine_rec: Optional[QuarantineRecord] = None
        if fp.is_spoofed:
            quarantine_rec = self.defense_mgr.evaluate_and_enforce(
                device, spoof_score=fp.spoof_score, reason="Rogue hardware fingerprint detected"
            )

        # 3. Transmit security alert to Central Controller
        alert_payload = {
            "agent_id": self.config.agent_id,
            "hostname": self.config.hostname,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "usb_arrival",
            "device": {
                "device_id": device.device_id,
                "vendor_id": device.vendor_id,
                "product_id": device.product_id,
                "friendly_name": device.friendly_name,
                "is_hid": device.is_hid,
                "driver_service": device.driver_service,
            },
            "fingerprint": {
                "is_spoofed": fp.is_spoofed,
                "spoof_score": fp.spoof_score,
                "anomalies": fp.anomalies,
                "recommended_risk": fp.recommended_risk.value,
            },
            "quarantine_action": quarantine_rec.action.value if quarantine_rec else "none",
        }
        self._post_json(f"{self.config.controller_url}/api/fleet/events", alert_payload)

        # 4. Real-time exfiltration / covert-channel alert if storage or RNDIS/serial arrives
        svc_low = (device.driver_service or "").strip().lower()
        if svc_low in STORAGE_SERVICES or svc_low in COVERT_CHANNEL_SERVICES:
            exfil_findings = analyze_suspicious_exfiltration([device], use_mock=False)
            for ef in exfil_findings:
                log.warning(
                    "FleetAgent [%s/%s]: PERINGATAN EKSFILTRASI [%s] - %s",
                    self.config.hostname, self.config.ip_address, ef.risk_level.value.upper(), ef.title,
                )
                self._post_json(
                    f"{self.config.controller_url}/api/fleet/events",
                    {
                        "agent_id": self.config.agent_id,
                        "hostname": self.config.hostname,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "usb_exfiltration_alert",
                        "device": {"device_id": device.device_id, "friendly_name": device.friendly_name},
                        "finding": {
                            "title": ef.title,
                            "risk_level": ef.risk_level.value,
                            "evidence": ef.evidence,
                            "mitre_techniques": ef.mitre_techniques,
                            "recommendation": ef.recommendation,
                        },
                    },
                )

    def _handle_device_removed(self, device: USBDevice) -> None:
        """Event handler triggered upon device removal."""
        log.info("FleetAgent: Hardware removal event: %s", device.friendly_name)
        removal_payload = {
            "agent_id": self.config.agent_id,
            "hostname": self.config.hostname,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "usb_removal",
            "device_id": device.device_id,
        }
        self._post_json(f"{self.config.controller_url}/api/fleet/events", removal_payload)

    def _handle_keystroke_injection(self, metrics: KeystrokeMetrics) -> None:
        """Event handler triggered when keystroke shield flags robotic injection."""
        log.warning("FleetAgent: Superhuman keystroke injection intercepted! KPM: %.1f", metrics.current_kpm)
        payload = {
            "agent_id": self.config.agent_id,
            "hostname": self.config.hostname,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "keystroke_injection_alert",
            "metrics": asdict(metrics),
        }
        self._post_json(f"{self.config.controller_url}/api/fleet/events", payload)

    def _apply_server_policy(self, policy: dict[str, Any]) -> None:
        """Syncs local agent defense state with server policy."""
        if "global_allowlist" in policy:
            self.allowlist = policy["global_allowlist"]
        if "auto_quarantine" in policy:
            self.config.auto_quarantine = bool(policy["auto_quarantine"])
            self.defense_mgr.dry_run = not self.config.auto_quarantine

    def _queue_offline_post(self, url: str, data: dict[str, Any]) -> None:
        """Persist failed alert/job completion locally for store-and-forward delivery."""
        with self._queue_lock:
            try:
                self._queue_file.parent.mkdir(parents=True, exist_ok=True)
                lines: list[str] = []
                if self._queue_file.exists():
                    lines = self._queue_file.read_text(encoding="utf-8").splitlines()[-199:]
                lines.append(json.dumps({"url": url, "data": data}))
                self._queue_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
            except OSError as exc:
                log.debug("Failed writing offline queue: %s", exc)

    def _flush_offline_queue(self) -> int:
        """Replay queued offline events/completions in FIFO order when controller recovers."""
        with self._queue_lock:
            if not self._queue_file.exists():
                return 0
            try:
                lines = [ln for ln in self._queue_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            except OSError:
                return 0
            if not lines:
                return 0

            remaining: list[str] = []
            sent = 0
            for idx, ln in enumerate(lines):
                try:
                    item = json.loads(ln)
                    res = self._post_json(item["url"], item["data"], queue_on_failure=False)
                    if res is None:
                        remaining = lines[idx:]
                        break
                    sent += 1
                except Exception:
                    continue

            try:
                if remaining:
                    self._queue_file.write_text("\n".join(remaining) + "\n", encoding="utf-8")
                else:
                    self._queue_file.unlink(missing_ok=True)
            except OSError:
                pass
            if sent:
                log.info("FleetAgent: Replayed %d buffered offline event(s) to controller.", sent)
            return sent

    def _post_json(
        self,
        url: str,
        data: dict[str, Any],
        *,
        queue_on_failure: bool = True,
    ) -> Optional[dict[str, Any]]:
        """Utility for non-blocking HTTP/HTTPS POST requests to controller."""
        try:
            body = json.dumps(data).encode("utf-8")
            req = urllib.request.Request(
                url, data=body, headers={"Content-Type": "application/json"}, method="POST"
            )
            ssl_ctx = None
            if url.lower().startswith("https://") and self.config.ca_cert:
                ssl_ctx = ssl.create_default_context(cafile=self.config.ca_cert)
            with urllib.request.urlopen(req, timeout=3.0, context=ssl_ctx) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw)
        except Exception as exc:
            if queue_on_failure and ("/api/fleet/events" in url or "/api/fleet/jobs/" in url):
                self._queue_offline_post(url, data)
            log.debug("Agent POST to %s failed: %s", url, exc)
            return None
