"""PortWatch Central Fleet Controller & Policy Manager.

Aggregates telemetry from thousands of distributed PortWatch Endpoint Agents,
tracks fleet enrollment, monitors agent health beacons (heartbeats), and enforces
organization-wide USB security policies and global hardware allowlists.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from .db.database import SessionLocal, init_db
from .db.models_orm import FleetEndpointORM, FleetLogEntryORM, FleetScanJobORM, JITAccessRequestORM
from .logging_setup import get_logger

log = get_logger()


@dataclass
class FleetEndpoint:
    agent_id: str
    hostname: str
    os_info: str
    ip_address: str
    version: str = "1.0.0"
    enrolled_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "online"  # online, offline, degraded
    active_devices_count: int = 0
    quarantined_count: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class FleetPolicy:
    auto_quarantine: bool = False
    global_allowlist: list[str] = field(default_factory=list)
    heartbeat_interval_sec: float = 30.0
    allowed_microcontrollers: bool = False
    siem_forwarding_enabled: bool = True


@dataclass
class FleetSecurityEvent:
    event_id: str
    agent_id: str
    hostname: str
    timestamp: str
    event_type: str
    payload: dict[str, Any]


VALID_SCAN_TYPES = {
    "usb_recon",
    "hid_assessment",
    "security_controls",
    "exfiltration_analysis",
    "event_investigation",
}


@dataclass
class FleetScanJob:
    job_id: str
    agent_id: str
    hostname: str
    ip_address: str
    scan_types: list[str] = field(default_factory=lambda: [
        "usb_recon",
        "hid_assessment",
        "security_controls",
        "exfiltration_analysis",
        "event_investigation",
    ])
    export_reports: bool = True
    use_mock: bool = False
    status: str = "queued"  # queued, running, completed, failed
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    result_summary: dict[str, Any] = field(default_factory=dict)
    saved_artifacts: list[str] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class FleetLogEntry:
    timestamp: str
    level: str
    ip_address: str
    hostname: str
    agent_id: str
    message: str


@dataclass
class JITAccessRequest:
    request_id: str
    agent_id: str
    hostname: str
    ip_address: str
    vid_pid: str
    device_name: str
    reason: str
    requested_by: str = "end-user"
    duration_minutes: int = 30
    status: str = "pending"  # pending, approved, denied, expired
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: Optional[str] = None
    reviewed_by: Optional[str] = None


class FleetController:
    """Thread-safe Central Controller managing endpoints and enterprise policy."""

    def __init__(
        self,
        valid_enrollment_tokens: Optional[list[str]] = None,
        *,
        persist: bool = False,
        session_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self._lock = threading.RLock()
        env_token = os.getenv("PORTWATCH_ENROLL_TOKEN", "").strip()
        default_tokens = ["DEFAULT_CORP_ENROLL_TOKEN", "PORTWATCH-FLEET-2026"]
        if env_token:
            default_tokens.append(env_token)
        self.valid_tokens = set(valid_enrollment_tokens or default_tokens)
        self.endpoints: dict[str, FleetEndpoint] = {}
        self.policy = FleetPolicy()
        self.security_events: list[FleetSecurityEvent] = []
        self.scan_jobs: dict[str, FleetScanJob] = {}
        self.fleet_logs: list[FleetLogEntry] = []
        self.jit_requests: dict[str, JITAccessRequest] = {}
        self._endpoint_inventory: dict[str, set[str]] = {}
        self._agent_tokens: dict[str, str] = {}
        self.persist = persist
        self._session_factory = session_factory or SessionLocal
        if self.persist:
            init_db()
            self._load_from_db()

    def _load_from_db(self) -> None:
        try:
            with self._session_factory() as db:
                for row in db.query(FleetEndpointORM).all():
                    self.endpoints[row.agent_id] = FleetEndpoint(
                        agent_id=row.agent_id,
                        hostname=row.hostname,
                        os_info=row.os_info,
                        ip_address=row.ip_address,
                        version=row.version,
                        enrolled_at=row.enrolled_at,
                        last_seen=row.last_seen,
                        status=row.status,
                        active_devices_count=row.active_devices_count,
                        quarantined_count=row.quarantined_count,
                        metadata=json.loads(row.metadata_json or "{}"),
                    )
                for row in db.query(FleetScanJobORM).all():
                    self.scan_jobs[row.job_id] = FleetScanJob(
                        job_id=row.job_id,
                        agent_id=row.agent_id,
                        hostname=row.hostname,
                        ip_address=row.ip_address,
                        scan_types=json.loads(row.scan_types_json or "[]"),
                        export_reports=row.export_reports,
                        use_mock=row.use_mock,
                        status=row.status,
                        created_at=row.created_at,
                        started_at=row.started_at,
                        completed_at=row.completed_at,
                        result_summary=json.loads(row.result_summary_json or "{}"),
                        saved_artifacts=json.loads(row.saved_artifacts_json or "[]"),
                        logs=json.loads(row.logs_json or "[]"),
                        error=row.error,
                    )
                log_rows = (
                    db.query(FleetLogEntryORM)
                    .order_by(FleetLogEntryORM.id.desc())
                    .limit(500)
                    .all()
                )
                for row in reversed(log_rows):
                    self.fleet_logs.append(
                        FleetLogEntry(
                            timestamp=row.timestamp,
                            level=row.level,
                            ip_address=row.ip_address,
                            hostname=row.hostname,
                            agent_id=row.agent_id,
                            message=row.message,
                        )
                    )
                for row in db.query(JITAccessRequestORM).all():
                    self.jit_requests[row.request_id] = JITAccessRequest(
                        request_id=row.request_id,
                        agent_id=row.agent_id,
                        hostname=row.hostname,
                        ip_address=row.ip_address,
                        vid_pid=row.vid_pid,
                        device_name=row.device_name,
                        reason=row.reason,
                        requested_by=row.requested_by,
                        duration_minutes=row.duration_minutes,
                        status=row.status,
                        created_at=row.created_at,
                        expires_at=row.expires_at,
                        reviewed_by=row.reviewed_by,
                    )
        except Exception as exc:
            log.warning("FleetController: Gagal memuat state dari database: %s", exc)

    def _save_endpoint_db(self, ep: FleetEndpoint) -> None:
        if not self.persist:
            return
        try:
            with self._session_factory() as db:
                row = db.get(FleetEndpointORM, ep.agent_id)
                if row is None:
                    row = FleetEndpointORM(agent_id=ep.agent_id)
                    db.add(row)
                row.hostname = ep.hostname
                row.os_info = ep.os_info
                row.ip_address = ep.ip_address
                row.version = ep.version
                row.enrolled_at = ep.enrolled_at
                row.last_seen = ep.last_seen
                row.status = ep.status
                row.active_devices_count = ep.active_devices_count
                row.quarantined_count = ep.quarantined_count
                row.metadata_json = json.dumps(ep.metadata)
                db.commit()
        except Exception as exc:
            log.warning("FleetController: Gagal menyimpan endpoint %s ke DB: %s", ep.agent_id, exc)

    def _save_job_db(self, job: FleetScanJob) -> None:
        if not self.persist:
            return
        try:
            with self._session_factory() as db:
                row = db.get(FleetScanJobORM, job.job_id)
                if row is None:
                    row = FleetScanJobORM(job_id=job.job_id, agent_id=job.agent_id)
                    db.add(row)
                row.agent_id = job.agent_id
                row.hostname = job.hostname
                row.ip_address = job.ip_address
                row.scan_types_json = json.dumps(job.scan_types)
                row.export_reports = job.export_reports
                row.use_mock = job.use_mock
                row.status = job.status
                row.created_at = job.created_at
                row.started_at = job.started_at
                row.completed_at = job.completed_at
                row.result_summary_json = json.dumps(job.result_summary)
                row.saved_artifacts_json = json.dumps(job.saved_artifacts)
                row.logs_json = json.dumps(job.logs)
                row.error = job.error
                db.commit()
        except Exception as exc:
            log.warning("FleetController: Gagal menyimpan job %s ke DB: %s", job.job_id, exc)

    def _save_log_db(self, entry: FleetLogEntry) -> None:
        if not self.persist:
            return
        try:
            with self._session_factory() as db:
                db.add(
                    FleetLogEntryORM(
                        timestamp=entry.timestamp,
                        level=entry.level,
                        ip_address=entry.ip_address,
                        hostname=entry.hostname,
                        agent_id=entry.agent_id,
                        message=entry.message,
                    )
                )
                db.commit()
        except Exception as exc:
            log.debug("FleetController: Gagal menyimpan log ke DB: %s", exc)

    def _save_jit_db(self, req: JITAccessRequest) -> None:
        if not self.persist:
            return
        try:
            with self._session_factory() as db:
                row = db.get(JITAccessRequestORM, req.request_id)
                if row is None:
                    row = JITAccessRequestORM(request_id=req.request_id, agent_id=req.agent_id)
                    db.add(row)
                row.hostname = req.hostname
                row.ip_address = req.ip_address
                row.vid_pid = req.vid_pid
                row.device_name = req.device_name
                row.reason = req.reason
                row.requested_by = req.requested_by
                row.duration_minutes = req.duration_minutes
                row.status = req.status
                row.created_at = req.created_at
                row.expires_at = req.expires_at
                row.reviewed_by = req.reviewed_by
                db.commit()
        except Exception as exc:
            log.warning("FleetController: Gagal menyimpan JIT request %s ke DB: %s", req.request_id, exc)

    def _append_log(
        self,
        level: str,
        message: str,
        *,
        ip_address: str = "-",
        hostname: str = "controller",
        agent_id: str = "-",
    ) -> None:
        entry = FleetLogEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            level=level,
            ip_address=ip_address,
            hostname=hostname,
            agent_id=agent_id,
            message=message,
        )
        self.fleet_logs.append(entry)
        if len(self.fleet_logs) > 1000:
            self.fleet_logs.pop(0)
        self._save_log_db(entry)

    def enroll_endpoint(
        self,
        agent_id: str,
        hostname: str,
        os_info: str,
        ip_address: str,
        enrollment_token: str,
        version: str = "1.0.0",
    ) -> tuple[bool, str, dict[str, Any]]:
        """Validate enrollment token and register new endpoint."""
        with self._lock:
            if enrollment_token not in self.valid_tokens:
                log.warning("FleetController: Unauthorized enrollment attempt from %s (Token: %s)", hostname, enrollment_token)
                return False, "Invalid or expired enrollment token.", {}

            now = datetime.now(timezone.utc).isoformat()
            endpoint = FleetEndpoint(
                agent_id=agent_id,
                hostname=hostname,
                os_info=os_info,
                ip_address=ip_address,
                version=version,
                enrolled_at=now,
                last_seen=now,
                status="online",
            )
            self.endpoints[agent_id] = endpoint
            self._agent_tokens[agent_id] = enrollment_token
            self._save_endpoint_db(endpoint)
            log.info("FleetController: Enrolled endpoint '%s' [%s] IP=%s (Total fleet: %d)", hostname, agent_id, ip_address, len(self.endpoints))
            self._append_log(
                "INFO",
                f"Endpoint terdaftar ke jaringan fleet (OS: {os_info}).",
                ip_address=ip_address,
                hostname=hostname,
                agent_id=agent_id,
            )
            return True, "Endpoint successfully enrolled.", self.get_policy_dict()

    def process_heartbeat(
        self,
        agent_id: str,
        status: str = "healthy",
        active_devices_count: int = 0,
        quarantined_count: int = 0,
    ) -> tuple[bool, dict[str, Any]]:
        """Update last-seen timestamp and deliver latest central policy."""
        with self._lock:
            endpoint = self.endpoints.get(agent_id)
            if not endpoint:
                return False, {}

            endpoint.last_seen = datetime.now(timezone.utc).isoformat()
            endpoint.status = "online" if status == "healthy" else "degraded"
            endpoint.active_devices_count = active_devices_count
            endpoint.quarantined_count = quarantined_count
            self._save_endpoint_db(endpoint)
            return True, self.get_policy_dict()

    def record_security_event(self, agent_id: str, event_type: str, data: dict[str, Any]) -> None:
        """Ingest incoming security alert from an endpoint agent."""
        with self._lock:
            import uuid
            endpoint = self.endpoints.get(agent_id)
            hostname = endpoint.hostname if endpoint else "Unknown-Host"
            sec_event = FleetSecurityEvent(
                event_id=f"EVT-{uuid.uuid4().hex[:8].upper()}",
                agent_id=agent_id,
                hostname=hostname,
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type=event_type,
                payload=data,
            )
            self.security_events.append(sec_event)
            # Keep event buffer bounded
            if len(self.security_events) > 5000:
                self.security_events.pop(0)

            log.info("FleetController: Ingested event '%s' from agent %s [%s]", event_type, hostname, agent_id)

    def update_global_allowlist(self, allowlist_items: list[str]) -> None:
        """Update enterprise-wide USB allowlist propagated to all agents."""
        with self._lock:
            self.policy.global_allowlist = list(set(allowlist_items))
            log.info("FleetController: Global allowlist updated with %d entries.", len(self.policy.global_allowlist))

    def set_quarantine_mode(self, enabled: bool) -> None:
        """Toggle fleet-wide auto-quarantine mode."""
        with self._lock:
            self.policy.auto_quarantine = enabled
            log.info("FleetController: Fleet auto-quarantine set to %s.", enabled)

    def get_fleet_summary(self) -> dict[str, Any]:
        """Return high-level fleet statistics for the SOC Management Console."""
        with self._lock:
            total = len(self.endpoints)
            online = sum(1 for ep in self.endpoints.values() if ep.status == "online")
            total_quarantined = sum(ep.quarantined_count for ep in self.endpoints.values())
            return {
                "total_endpoints": total,
                "online_endpoints": online,
                "offline_endpoints": total - online,
                "total_quarantined_devices": total_quarantined,
                "total_security_events": len(self.security_events),
                "auto_quarantine_enabled": self.policy.auto_quarantine,
                "allowlist_entries_count": len(self.policy.global_allowlist),
            }

    def get_policy_dict(self) -> dict[str, Any]:
        jit_items = self.get_active_jit_allowlist()
        merged_allowlist = list(dict.fromkeys(list(self.policy.global_allowlist) + jit_items))
        return {
            "auto_quarantine": self.policy.auto_quarantine,
            "global_allowlist": merged_allowlist,
            "active_jit_allowlist": jit_items,
            "heartbeat_interval_sec": self.policy.heartbeat_interval_sec,
            "allowed_microcontrollers": self.policy.allowed_microcontrollers,
        }

    def dispatch_scan_by_ip(
        self,
        target_ips: Optional[list[str]] = None,
        *,
        all_online: bool = False,
        scan_types: Optional[list[str]] = None,
        export_reports: bool = True,
        use_mock: bool = False,
    ) -> dict[str, Any]:
        """Queue assessment jobs for specific target IP(s) or all online endpoints."""
        requested_scans = scan_types or [
            "usb_recon",
            "hid_assessment",
            "security_controls",
            "exfiltration_analysis",
            "event_investigation",
        ]
        invalid_scans = [s for s in requested_scans if s not in VALID_SCAN_TYPES]
        if invalid_scans:
            raise ValueError(f"Unsupported scan_types: {', '.join(invalid_scans)}")
        with self._lock:
            matched_endpoints: list[FleetEndpoint] = []
            not_found_ips: list[str] = []
            invalid_ips: list[str] = []

            if all_online:
                matched_endpoints = [ep for ep in self.endpoints.values() if ep.status == "online"]
            else:
                clean_ips: list[str] = []
                for raw_ip in (target_ips or []):
                    ip_str = raw_ip.strip()
                    if not ip_str:
                        continue
                    try:
                        ipaddress.ip_address(ip_str)
                        clean_ips.append(ip_str)
                    except ValueError:
                        invalid_ips.append(ip_str)

                for ip_str in dict.fromkeys(clean_ips):
                    eps = [ep for ep in self.endpoints.values() if ep.ip_address == ip_str]
                    if not eps:
                        not_found_ips.append(ip_str)
                    else:
                        matched_endpoints.extend(eps)

            dispatched_jobs: list[FleetScanJob] = []
            for ep in matched_endpoints:
                job_id = f"JOB-{uuid.uuid4().hex[:8].upper()}"
                job = FleetScanJob(
                    job_id=job_id,
                    agent_id=ep.agent_id,
                    hostname=ep.hostname,
                    ip_address=ep.ip_address,
                    scan_types=list(requested_scans),
                    export_reports=export_reports,
                    use_mock=use_mock,
                )
                self.scan_jobs[job_id] = job
                self._save_job_db(job)
                dispatched_jobs.append(job)
                log.info(
                    "FleetController: Queued scan job %s for target %s (%s) [scans=%s]",
                    job_id, ep.hostname, ep.ip_address, ",".join(requested_scans),
                )
                self._append_log(
                    "INFO",
                    f"Job {job_id} dijadwalkan untuk target {ep.ip_address} ({', '.join(requested_scans)}).",
                    ip_address=ep.ip_address,
                    hostname=ep.hostname,
                    agent_id=ep.agent_id,
                )

            if len(self.scan_jobs) > 500:
                oldest_keys = list(self.scan_jobs.keys())[:-500]
                for k in oldest_keys:
                    self.scan_jobs.pop(k, None)

            return {
                "dispatched_count": len(dispatched_jobs),
                "jobs": dispatched_jobs,
                "not_found_ips": not_found_ips,
                "invalid_ips": invalid_ips,
            }

    def sign_job(self, job_id: str, agent_id: str, scan_types: list[str]) -> str:
        """Compute HMAC-SHA256 signature for a dispatched job using the agent's enrollment token."""
        env_token = os.getenv("PORTWATCH_ENROLL_TOKEN", "").strip()
        secret = (
            self._agent_tokens.get(agent_id)
            or (env_token if env_token and env_token in self.valid_tokens else None)
            or (sorted(self.valid_tokens)[0] if self.valid_tokens else "DEFAULT_CORP_ENROLL_TOKEN")
        )
        msg = f"{job_id}:{agent_id}:{','.join(scan_types)}".encode("utf-8")
        return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def pop_pending_jobs(self, agent_id: str) -> list[dict[str, Any]]:
        """Return queued scan jobs for an agent and mark them running."""
        with self._lock:
            pending: list[dict[str, Any]] = []
            now = datetime.now(timezone.utc).isoformat()
            for job in self.scan_jobs.values():
                if job.agent_id == agent_id and job.status == "queued":
                    job.status = "running"
                    job.started_at = now
                    self._save_job_db(job)
                    pending.append({
                        "job_id": job.job_id,
                        "scan_types": job.scan_types,
                        "export_reports": job.export_reports,
                        "use_mock": job.use_mock,
                        "signature": self.sign_job(job.job_id, job.agent_id, job.scan_types),
                    })
                    self._append_log(
                        "INFO",
                        f"Job {job.job_id} diambil oleh agent {job.ip_address} dan mulai berjalan.",
                        ip_address=job.ip_address,
                        hostname=job.hostname,
                        agent_id=job.agent_id,
                    )
            return pending

    def complete_scan_job(
        self,
        job_id: str,
        agent_id: str,
        status: str,
        result_summary: Optional[dict[str, Any]] = None,
        saved_artifacts: Optional[list[str]] = None,
        logs: Optional[list[str]] = None,
        error: Optional[str] = None,
    ) -> tuple[bool, str]:
        """Record completion or failure of a target host scan job."""
        with self._lock:
            job = self.scan_jobs.get(job_id)
            if not job:
                return False, "Scan job not found."
            if job.agent_id != agent_id:
                return False, "Agent ID mismatch for scan job."

            job.status = "completed" if status == "completed" else "failed"
            job.completed_at = datetime.now(timezone.utc).isoformat()
            job.result_summary = result_summary or {}
            job.saved_artifacts = list(saved_artifacts or [])
            job.logs = list(logs or [])
            job.error = error

            ep = self.endpoints.get(agent_id)
            if ep:
                ep.metadata["last_job_id"] = job.job_id
                ep.metadata["last_job_status"] = job.status
                ep.metadata["last_saved_artifacts"] = job.saved_artifacts
                ep.metadata["last_summary"] = job.result_summary
                self._save_endpoint_db(ep)
            self._save_job_db(job)

            lvl = "INFO" if job.status == "completed" else "ERROR"
            msg = (
                f"Job {job.job_id} selesai pada {job.ip_address} "
                f"(devices={job.result_summary.get('devices', 0)}, "
                f"findings={job.result_summary.get('findings', 0)}, "
                f"artifacts={len(job.saved_artifacts)})."
                if job.status == "completed"
                else f"Job {job.job_id} gagal pada {job.ip_address}: {error or 'Unknown error'}"
            )
            log.info("FleetController: %s", msg)
            self._append_log(
                lvl,
                msg,
                ip_address=job.ip_address,
                hostname=job.hostname,
                agent_id=job.agent_id,
            )
            return True, "Job status recorded."

    def get_jobs(self, ip_address: Optional[str] = None) -> list[FleetScanJob]:
        with self._lock:
            jobs = list(self.scan_jobs.values())
            if ip_address:
                ip_clean = ip_address.strip()
                jobs = [j for j in jobs if j.ip_address == ip_clean]
            return list(reversed(jobs))

    def get_fleet_logs(self, limit: int = 100, ip_address: Optional[str] = None) -> list[FleetLogEntry]:
        with self._lock:
            entries = list(self.fleet_logs)
            if ip_address:
                ip_clean = ip_address.strip()
                entries = [e for e in entries if e.ip_address == ip_clean]
            return list(reversed(entries[-limit:]))

    # ------------------------------------------------------------------
    # Just-in-Time (JIT) Temporary USB Access Workflow
    # ------------------------------------------------------------------

    def request_jit_access(
        self,
        agent_id: str,
        vid_pid: str,
        device_name: str,
        reason: str,
        *,
        requested_by: str = "end-user",
        duration_minutes: int = 30,
    ) -> JITAccessRequest:
        with self._lock:
            ep = self.endpoints.get(agent_id)
            hostname = ep.hostname if ep else "unknown-host"
            ip_addr = ep.ip_address if ep else "-"
            req = JITAccessRequest(
                request_id=f"JIT-{uuid.uuid4().hex[:8].upper()}",
                agent_id=agent_id,
                hostname=hostname,
                ip_address=ip_addr,
                vid_pid=vid_pid.strip().upper(),
                device_name=device_name.strip(),
                reason=reason.strip(),
                requested_by=requested_by.strip() or "end-user",
                duration_minutes=max(5, min(int(duration_minutes), 480)),
            )
            self.jit_requests[req.request_id] = req
            self._save_jit_db(req)
            self._append_log(
                "INFO",
                f"Permintaan akses JIT {req.request_id} untuk {req.vid_pid} ({req.device_name}, {req.duration_minutes}m): {req.reason}",
                ip_address=ip_addr,
                hostname=hostname,
                agent_id=agent_id,
            )
            return req

    def approve_jit_access(self, request_id: str, reviewed_by: str = "soc-admin") -> tuple[bool, Optional[JITAccessRequest]]:
        with self._lock:
            req = self.jit_requests.get(request_id)
            if not req:
                return False, None
            req.status = "approved"
            req.reviewed_by = reviewed_by
            req.expires_at = (datetime.now(timezone.utc) + timedelta(minutes=req.duration_minutes)).isoformat()
            self._save_jit_db(req)
            self._append_log(
                "INFO",
                f"Akses JIT {req.request_id} ({req.vid_pid}) DISETUJUI oleh {reviewed_by} s.d. {req.expires_at}.",
                ip_address=req.ip_address,
                hostname=req.hostname,
                agent_id=req.agent_id,
            )
            return True, req

    def deny_jit_access(self, request_id: str, reviewed_by: str = "soc-admin") -> tuple[bool, Optional[JITAccessRequest]]:
        with self._lock:
            req = self.jit_requests.get(request_id)
            if not req:
                return False, None
            req.status = "denied"
            req.reviewed_by = reviewed_by
            self._save_jit_db(req)
            self._append_log(
                "WARNING",
                f"Akses JIT {req.request_id} ({req.vid_pid}) DITOLAK oleh {reviewed_by}.",
                ip_address=req.ip_address,
                hostname=req.hostname,
                agent_id=req.agent_id,
            )
            return True, req

    def get_active_jit_allowlist(self) -> list[str]:
        with self._lock:
            now = datetime.now(timezone.utc)
            active: list[str] = []
            for req in self.jit_requests.values():
                if req.status != "approved" or not req.expires_at:
                    continue
                try:
                    exp = datetime.fromisoformat(req.expires_at)
                    if exp.tzinfo is None:
                        exp = exp.replace(tzinfo=timezone.utc)
                    if now <= exp:
                        active.append(req.vid_pid)
                    else:
                        req.status = "expired"
                        self._save_jit_db(req)
                except ValueError:
                    continue
            return list(dict.fromkeys(active))

    def get_jit_requests(self) -> list[JITAccessRequest]:
        with self._lock:
            self.get_active_jit_allowlist()
            return list(reversed(list(self.jit_requests.values())))

    # ------------------------------------------------------------------
    # Peer-Group Fleet Baseline & Outlier Detection
    # ------------------------------------------------------------------

    def record_endpoint_inventory(self, agent_id: str, vid_pids: list[str]) -> None:
        with self._lock:
            cleaned = {v.strip().upper() for v in vid_pids if v and ":" in v}
            self._endpoint_inventory[agent_id] = cleaned

    def detect_peer_group_anomalies(self, *, rarity_threshold: float = 0.34) -> list[dict[str, Any]]:
        """Identify rare VID:PID outliers across enrolled fleet endpoints (requires >= 3 peers)."""
        with self._lock:
            peer_count = len(self._endpoint_inventory)
            if peer_count < 3:
                return []

            freq: dict[str, list[str]] = {}
            for agent_id, pairs in self._endpoint_inventory.items():
                for vp in pairs:
                    freq.setdefault(vp, []).append(agent_id)

            anomalies: list[dict[str, Any]] = []
            for vp, holders in sorted(freq.items()):
                ratio = len(holders) / peer_count
                if ratio <= rarity_threshold:
                    for aid in holders:
                        ep = self.endpoints.get(aid)
                        anomalies.append({
                            "vid_pid": vp,
                            "agent_id": aid,
                            "hostname": ep.hostname if ep else aid,
                            "ip_address": ep.ip_address if ep else "-",
                            "peer_prevalence": f"{len(holders)}/{peer_count} ({int(ratio * 100)}%)",
                            "reason": f"Perangkat {vp} hanya muncul di {len(holders)} dari {peer_count} komputer fleet.",
                        })
            return anomalies
