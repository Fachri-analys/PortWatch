"""Repository pattern for persisting and retrieving AssessmentSession to/from SQLAlchemy."""
from __future__ import annotations

import json
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import SessionLocal, init_db
from .models_orm import (
    AssessmentSessionORM,
    ControlCheckORM,
    CustodyEntryORM,
    DetectionScenarioORM,
    EventRecordORM,
    FindingORM,
    USBDeviceORM,
)
from ..models import (
    AssessmentSession,
    ConfidenceLevel,
    ControlCheckResult,
    ControlStatus,
    CustodyEntry,
    DetectionScenario,
    EventRecord,
    Finding,
    FindingType,
    RiskLevel,
    USBDevice,
    ValidationStatus,
    VerificationStatus,
)


class SessionRepository:
    """Manages transactional database storage of assessment sessions."""

    def __init__(self, db: Optional[Session] = None) -> None:
        init_db()
        self._db = db

    def _get_session(self) -> Session:
        return self._db if self._db else SessionLocal()

    def save(self, session: AssessmentSession, output_dir: str = "") -> int:
        """Persist an AssessmentSession to database. Returns the database record ID."""
        db = self._get_session()
        try:
            orm_session = AssessmentSessionORM(
                engagement_name=session.engagement_name,
                operator=session.operator,
                authorization_reference=session.authorization_reference,
                started_at=session.started_at,
                output_dir=output_dir,
                system_info_json=json.dumps(session.system_info),
                methods_used_json=json.dumps(session.methods_used),
                limitations_json=json.dumps(session.limitations),
                event_access_issues_json=json.dumps(session.event_access_issues),
            )

            # 1. Devices
            for d in session.devices:
                orm_session.devices.append(
                    USBDeviceORM(
                        device_id=d.device_id,
                        device_name=d.device_name,
                        description=d.description,
                        vendor_id=d.vendor_id,
                        product_id=d.product_id,
                        serial_number=d.serial_number,
                        manufacturer=d.manufacturer,
                        device_class=d.device_class or "USB",
                        is_hid=d.is_hid,
                        status=d.status,
                        allowlist_match=d.allowlist_match,
                        has_stable_serial=d.has_stable_serial,
                        driver_service=d.driver_service,
                        first_connected=d.first_connected,
                        last_connected=d.last_connected,
                        registry_path=d.registry_path,
                        verify_command=d.verify_command,
                    )
                )

            # 2. Findings
            for f in session.findings:
                orm_session.findings.append(
                    FindingORM(
                        finding_id=f.finding_id,
                        module=f.module,
                        title=f.title,
                        risk_level=f.risk_level.value,
                        finding_type=f.finding_type.value,
                        confidence=f.confidence.value,
                        description=f.description,
                        recommendation=f.recommendation,
                        assessment_criteria=f.assessment_criteria,
                        potential_impact=f.potential_impact,
                        data_source=f.data_source,
                        affected_object=f.affected_object,
                        verify_command=f.verify_command,
                        validation_status=f.validation_status.value,
                        evidence_json=json.dumps(f.evidence),
                        mitre_techniques_json=json.dumps(f.mitre_techniques),
                        timestamp=f.timestamp,
                    )
                )

            # 3. Control Checks
            for c in session.control_checks:
                orm_session.control_checks.append(
                    ControlCheckORM(
                        control_name=c.control_name,
                        category=c.category,
                        expected_state=c.expected_state,
                        observed_state=c.observed_state,
                        compliant=c.compliant,
                        status=c.status.value,
                        risk_level=c.risk_level.value,
                        evidence=c.evidence,
                        recommendation=c.recommendation,
                        data_source=getattr(c, "data_source", ""),
                        verify_command=getattr(c, "verify_command", ""),
                        explanation=getattr(c, "explanation", ""),
                    )
                )

            # 4. Events
            for ev in session.events:
                orm_session.events.append(
                    EventRecordORM(
                        event_id=ev.event_id,
                        timestamp=ev.time_created,
                        channel=ev.log_name,
                        provider_name=ev.source,
                        level=ev.level,
                        computer_name=ev.computer or "",
                        message=ev.message,
                        raw_xml=ev.raw_xml,
                    )
                )

            # 5. Detection Scenarios
            for sc in session.detection_scenarios:
                orm_session.detection_scenarios.append(
                    DetectionScenarioORM(
                        name=sc.name,
                        description=sc.description,
                        expected_detection=sc.expected_detection,
                        actual_detection=sc.actual_detection,
                        verification_status=sc.verification_status.value,
                        evidence=sc.evidence,
                    )
                )

            # 6. Custody entries
            for ce in session.custody_log:
                orm_session.custody_entries.append(
                    CustodyEntryORM(
                        artifact=ce.artifact,
                        sha256=ce.sha256,
                        recorded_at=ce.recorded_at,
                        app_version=ce.app_version,
                    )
                )

            db.add(orm_session)
            db.commit()
            db.refresh(orm_session)
            return orm_session.id
        except Exception:
            db.rollback()
            raise
        finally:
            if not self._db:
                db.close()

    def get_by_id(self, session_id: int) -> Optional[AssessmentSession]:
        """Retrieve an AssessmentSession from database by primary key."""
        db = self._get_session()
        try:
            stmt = select(AssessmentSessionORM).where(AssessmentSessionORM.id == session_id)
            orm_session = db.scalar(stmt)
            if not orm_session:
                return None

            s = AssessmentSession(
                started_at=orm_session.started_at,
                operator=orm_session.operator,
                engagement_name=orm_session.engagement_name,
                authorization_reference=orm_session.authorization_reference,
                system_info=json.loads(orm_session.system_info_json or "{}"),
                methods_used=json.loads(orm_session.methods_used_json or "[]"),
                limitations=json.loads(orm_session.limitations_json or "[]"),
                event_access_issues=json.loads(orm_session.event_access_issues_json or "[]"),
            )

            # Reconstruct Devices
            for d in orm_session.devices:
                s.devices.append(
                    USBDevice(
                        device_id=d.device_id,
                        friendly_name=d.device_name,
                        vendor_id=d.vendor_id,
                        product_id=d.product_id,
                        serial_number=d.serial_number,
                        manufacturer=d.manufacturer,
                        device_class=d.device_class,
                        first_connected=d.first_connected,
                        last_connected=d.last_connected,
                        is_hid=d.is_hid,
                        status=d.status,
                        has_stable_serial=d.has_stable_serial,
                        driver_service=d.driver_service,
                        allowlist_match=d.allowlist_match,
                        registry_path=d.registry_path,
                        verify_command=d.verify_command,
                    )
                )

            # Reconstruct Findings
            for f in orm_session.findings:
                # Find matching enum values safely
                risk = next((r for r in RiskLevel if r.value == f.risk_level), RiskLevel.INFO)
                ftype = next((ft for ft in FindingType if ft.value == f.finding_type), FindingType.INDICATOR)
                conf = next((cf for cf in ConfidenceLevel if cf.value == f.confidence), ConfidenceLevel.POSSIBLE)
                vstatus = next((vs for vs in ValidationStatus if vs.value == f.validation_status), ValidationStatus.UNVALIDATED)

                s.findings.append(
                    Finding(
                        finding_id=f.finding_id,
                        module=f.module,
                        title=f.title,
                        risk_level=risk,
                        finding_type=ftype,
                        confidence=conf,
                        description=f.description,
                        recommendation=f.recommendation,
                        assessment_criteria=f.assessment_criteria,
                        potential_impact=f.potential_impact,
                        data_source=f.data_source,
                        affected_object=f.affected_object,
                        verify_command=f.verify_command,
                        validation_status=vstatus,
                        evidence=json.loads(f.evidence_json or "[]"),
                        mitre_techniques=json.loads(f.mitre_techniques_json or "[]"),
                        timestamp=f.timestamp,
                    )
                )

            # Reconstruct Controls
            for c in orm_session.control_checks:
                cstatus = next((cs for cs in ControlStatus if cs.value == c.status), ControlStatus.UNKNOWN)
                crisk = next((r for r in RiskLevel if r.value == c.risk_level), RiskLevel.INFO)
                s.control_checks.append(
                    ControlCheckResult(
                        control_name=c.control_name,
                        category=c.category,
                        expected_state=c.expected_state,
                        observed_state=c.observed_state,
                        compliant=c.compliant,
                        status=cstatus,
                        risk_level=crisk,
                        evidence=c.evidence,
                        recommendation=c.recommendation,
                        data_source=c.data_source,
                        verify_command=c.verify_command,
                        explanation=c.explanation,
                    )
                )

            # Reconstruct Events
            for ev in orm_session.events:
                s.events.append(
                    EventRecord(
                        event_id=ev.event_id,
                        log_name=ev.channel,
                        source=ev.provider_name,
                        level=ev.level,
                        time_created=ev.timestamp,
                        message=ev.message,
                        computer=ev.computer_name or None,
                        raw_xml=ev.raw_xml,
                    )
                )

            # Reconstruct Detection Scenarios
            for sc in orm_session.detection_scenarios:
                ver_status = next(
                    (vs for vs in VerificationStatus if vs.value == sc.verification_status),
                    VerificationStatus.PENDING,
                )
                s.detection_scenarios.append(
                    DetectionScenario(
                        name=sc.name,
                        description=sc.description,
                        expected_detection=sc.expected_detection,
                        actual_detection=sc.actual_detection,
                        verification_status=ver_status,
                        evidence=sc.evidence,
                    )
                )

            # Reconstruct Custody
            for ce in orm_session.custody_entries:
                s.custody_log.append(
                    CustodyEntry(
                        artifact=ce.artifact,
                        sha256=ce.sha256,
                        recorded_at=ce.recorded_at,
                        app_version=ce.app_version,
                    )
                )

            return s
        finally:
            if not self._db:
                db.close()

    def list_all(self) -> list[dict[str, str | int]]:
        """List summary of all persisted assessment sessions."""
        db = self._get_session()
        try:
            stmt = select(
                AssessmentSessionORM.id,
                AssessmentSessionORM.engagement_name,
                AssessmentSessionORM.operator,
                AssessmentSessionORM.started_at,
            ).order_by(AssessmentSessionORM.id.desc())
            results = db.execute(stmt).all()
            return [
                {
                    "id": r[0],
                    "engagement_name": r[1],
                    "operator": r[2],
                    "started_at": r[3],
                }
                for r in results
            ]
        finally:
            if not self._db:
                db.close()
