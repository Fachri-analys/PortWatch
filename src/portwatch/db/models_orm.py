"""SQLAlchemy ORM models representing PortWatch assessment entities."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


class AssessmentSessionORM(Base):
    __tablename__ = "assessment_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    engagement_name: Mapped[str] = mapped_column(String(255), default="Unnamed Engagement", index=True)
    operator: Mapped[str] = mapped_column(String(255), default="Unknown")
    authorization_reference: Mapped[str] = mapped_column(String(255), default="")
    started_at: Mapped[str] = mapped_column(String(64), index=True)
    output_dir: Mapped[str] = mapped_column(String(512), default="")
    system_info_json: Mapped[str] = mapped_column(Text, default="{}")
    methods_used_json: Mapped[str] = mapped_column(Text, default="[]")
    limitations_json: Mapped[str] = mapped_column(Text, default="[]")
    event_access_issues_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Relationships
    devices: Mapped[list["USBDeviceORM"]] = relationship(
        "USBDeviceORM", back_populates="session", cascade="all, delete-orphan"
    )
    findings: Mapped[list["FindingORM"]] = relationship(
        "FindingORM", back_populates="session", cascade="all, delete-orphan"
    )
    control_checks: Mapped[list["ControlCheckORM"]] = relationship(
        "ControlCheckORM", back_populates="session", cascade="all, delete-orphan"
    )
    events: Mapped[list["EventRecordORM"]] = relationship(
        "EventRecordORM", back_populates="session", cascade="all, delete-orphan"
    )
    detection_scenarios: Mapped[list["DetectionScenarioORM"]] = relationship(
        "DetectionScenarioORM", back_populates="session", cascade="all, delete-orphan"
    )
    custody_entries: Mapped[list["CustodyEntryORM"]] = relationship(
        "CustodyEntryORM", back_populates="session", cascade="all, delete-orphan"
    )


class USBDeviceORM(Base):
    __tablename__ = "usb_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), index=True)
    device_id: Mapped[str] = mapped_column(String(512), index=True)
    device_name: Mapped[str] = mapped_column(String(255), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    vendor_id: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    product_id: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    serial_number: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    manufacturer: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    device_class: Mapped[str] = mapped_column(String(64), default="USB")
    is_hid: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(64), default="Unknown")
    allowlist_match: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    has_stable_serial: Mapped[bool] = mapped_column(Boolean, default=False)
    driver_service: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    first_connected: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_connected: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    registry_path: Mapped[str] = mapped_column(Text, default="")
    verify_command: Mapped[str] = mapped_column(Text, default="")

    session: Mapped["AssessmentSessionORM"] = relationship("AssessmentSessionORM", back_populates="devices")


class FindingORM(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[str] = mapped_column(String(32), index=True)
    module: Mapped[str] = mapped_column(String(128), default="general")
    title: Mapped[str] = mapped_column(String(255))
    risk_level: Mapped[str] = mapped_column(String(32), index=True)
    finding_type: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    assessment_criteria: Mapped[str] = mapped_column(Text, default="")
    potential_impact: Mapped[str] = mapped_column(Text, default="")
    data_source: Mapped[str] = mapped_column(String(255), default="")
    affected_object: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    verify_command: Mapped[str] = mapped_column(Text, default="")
    validation_status: Mapped[str] = mapped_column(String(64), default="Unvalidated")
    evidence_json: Mapped[str] = mapped_column(Text, default="[]")
    mitre_techniques_json: Mapped[str] = mapped_column(Text, default="[]")
    timestamp: Mapped[str] = mapped_column(String(64), default="")

    session: Mapped["AssessmentSessionORM"] = relationship("AssessmentSessionORM", back_populates="findings")


class ControlCheckORM(Base):
    __tablename__ = "control_checks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), index=True)
    control_name: Mapped[str] = mapped_column(String(255), index=True)
    category: Mapped[str] = mapped_column(String(64), default="")
    expected_state: Mapped[str] = mapped_column(Text, default="")
    observed_state: Mapped[str] = mapped_column(Text, default="")
    compliant: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="UNKNOWN")
    risk_level: Mapped[str] = mapped_column(String(32), default="Info")
    evidence: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    data_source: Mapped[str] = mapped_column(String(255), default="")
    verify_command: Mapped[str] = mapped_column(Text, default="")
    explanation: Mapped[str] = mapped_column(Text, default="")

    session: Mapped["AssessmentSessionORM"] = relationship("AssessmentSessionORM", back_populates="control_checks")


class EventRecordORM(Base):
    __tablename__ = "event_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[int] = mapped_column(Integer, index=True)
    timestamp: Mapped[str] = mapped_column(String(64))
    channel: Mapped[str] = mapped_column(String(128), default="")
    provider_name: Mapped[str] = mapped_column(String(128), default="")
    level: Mapped[str] = mapped_column(String(32), default="Information")
    computer_name: Mapped[str] = mapped_column(String(128), default="")
    message: Mapped[str] = mapped_column(Text, default="")
    raw_xml: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    session: Mapped["AssessmentSessionORM"] = relationship("AssessmentSessionORM", back_populates="events")


class DetectionScenarioORM(Base):
    __tablename__ = "detection_scenarios"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    expected_detection: Mapped[bool] = mapped_column(Boolean, default=True)
    actual_detection: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    verification_status: Mapped[str] = mapped_column(String(64), default="Pending")
    evidence: Mapped[str] = mapped_column(Text, default="")

    session: Mapped["AssessmentSessionORM"] = relationship("AssessmentSessionORM", back_populates="detection_scenarios")


class CustodyEntryORM(Base):
    __tablename__ = "custody_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(Integer, ForeignKey("assessment_sessions.id", ondelete="CASCADE"), index=True)
    artifact: Mapped[str] = mapped_column(String(512))
    sha256: Mapped[str] = mapped_column(String(64))
    recorded_at: Mapped[str] = mapped_column(String(64))
    app_version: Mapped[str] = mapped_column(String(32), default="1.1")

    session: Mapped["AssessmentSessionORM"] = relationship("AssessmentSessionORM", back_populates="custody_entries")


class FleetEndpointORM(Base):
    __tablename__ = "fleet_endpoints"

    agent_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os_info: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="", index=True)
    version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    enrolled_at: Mapped[str] = mapped_column(String(64), default="")
    last_seen: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(32), default="online")
    active_devices_count: Mapped[int] = mapped_column(Integer, default=0)
    quarantined_count: Mapped[int] = mapped_column(Integer, default=0)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")


class FleetScanJobORM(Base):
    __tablename__ = "fleet_scan_jobs"

    job_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="", index=True)
    scan_types_json: Mapped[str] = mapped_column(Text, default="[]")
    export_reports: Mapped[bool] = mapped_column(Boolean, default=True)
    use_mock: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True)
    created_at: Mapped[str] = mapped_column(String(64), default="")
    started_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    completed_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    result_summary_json: Mapped[str] = mapped_column(Text, default="{}")
    saved_artifacts_json: Mapped[str] = mapped_column(Text, default="[]")
    logs_json: Mapped[str] = mapped_column(Text, default="[]")
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class FleetLogEntryORM(Base):
    __tablename__ = "fleet_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[str] = mapped_column(String(64), index=True)
    level: Mapped[str] = mapped_column(String(16), default="INFO")
    ip_address: Mapped[str] = mapped_column(String(64), default="-", index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="controller")
    agent_id: Mapped[str] = mapped_column(String(128), default="-")
    message: Mapped[str] = mapped_column(Text, default="")


class JITAccessRequestORM(Base):
    __tablename__ = "jit_access_requests"

    request_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    vid_pid: Mapped[str] = mapped_column(String(32), default="")
    device_name: Mapped[str] = mapped_column(String(255), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    requested_by: Mapped[str] = mapped_column(String(128), default="end-user")
    duration_minutes: Mapped[int] = mapped_column(Integer, default=30)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    created_at: Mapped[str] = mapped_column(String(64), default="")
    expires_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
