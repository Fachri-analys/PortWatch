import hashlib
import json

from portwatch import custody
from portwatch.models import AssessmentSession


def test_sha256_of_file_matches_hashlib(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("hello portwatch")
    expected = hashlib.sha256(b"hello portwatch").hexdigest()
    assert custody.sha256_of_file(f) == expected


def test_record_artifact_appends_to_session(tmp_path):
    f = tmp_path / "report.html"
    f.write_text("<html></html>")
    session = AssessmentSession()
    entry = custody.record_artifact(session, f)
    assert len(session.custody_log) == 1
    assert session.custody_log[0].sha256 == entry.sha256


def test_verify_artifact_true_for_unmodified(tmp_path):
    f = tmp_path / "data.csv"
    f.write_text("a,b,c")
    h = custody.sha256_of_file(f)
    assert custody.verify_artifact(f, h) is True


def test_verify_artifact_false_after_modification(tmp_path):
    f = tmp_path / "data.csv"
    f.write_text("a,b,c")
    h = custody.sha256_of_file(f)
    f.write_text("a,b,c,d")
    assert custody.verify_artifact(f, h) is False


# --- Regression: no stale hash entries when an artifact is overwritten -----

def test_record_artifact_replaces_stale_entry_on_overwrite(tmp_path):
    f = tmp_path / "report.html"
    f.write_text("<html>v1</html>")
    session = AssessmentSession()
    first = custody.record_artifact(session, f)

    f.write_text("<html>v2 completely different content</html>")
    second = custody.record_artifact(session, f)

    # Only ONE entry for this artifact path must remain, and it must be the
    # current hash -- the stale v1 hash must not linger in custody_log.
    matching = [e for e in session.custody_log if e.artifact == str(f)]
    assert len(matching) == 1
    assert matching[0].sha256 == second.sha256
    assert matching[0].sha256 != first.sha256


def test_record_artifact_different_paths_both_kept(tmp_path):
    f1 = tmp_path / "a.csv"
    f2 = tmp_path / "b.csv"
    f1.write_text("a")
    f2.write_text("b")
    session = AssessmentSession()
    custody.record_artifact(session, f1)
    custody.record_artifact(session, f2)
    assert len(session.custody_log) == 2


def test_custody_entry_records_app_version(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("hello")
    session = AssessmentSession()
    entry = custody.record_artifact(session, f)
    assert entry.app_version is not None


# --- Regression: integrity manifest generation ------------------------------

def test_write_manifest_lists_all_artifacts(tmp_path):
    f1 = tmp_path / "report.html"
    f2 = tmp_path / "findings.csv"
    f1.write_text("<html></html>")
    f2.write_text("a,b,c")
    session = AssessmentSession(engagement_name="Test Engagement")
    custody.record_artifact(session, f1)
    custody.record_artifact(session, f2)

    manifest_path = custody.write_manifest(session, tmp_path / "out")
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["engagement_name"] == "Test Engagement"
    assert len(manifest["artifacts"]) == 2
    assert "app_version" in manifest
    for entry in manifest["artifacts"]:
        assert "sha256" in entry
        assert "recorded_at" in entry
        assert "artifact" in entry


def test_manifest_note_explains_hash_limits(tmp_path):
    session = AssessmentSession()
    manifest_path = custody.write_manifest(session, tmp_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    note = manifest["manifest_note"].lower()
    assert "content" in note
    assert "authorship" in note or "author" in note


# --- Regression: bulk integrity verification across all artifacts ----------

def test_verify_all_all_ok(tmp_path):
    f1 = tmp_path / "a.csv"
    f2 = tmp_path / "b.csv"
    f1.write_text("a")
    f2.write_text("b")
    session = AssessmentSession()
    custody.record_artifact(session, f1)
    custody.record_artifact(session, f2)

    results = custody.verify_all(session)
    assert len(results) == 2
    assert all(r.ok for r in results)


def test_verify_all_detects_tampering(tmp_path):
    f = tmp_path / "report.html"
    f.write_text("original")
    session = AssessmentSession()
    custody.record_artifact(session, f)

    f.write_text("TAMPERED")
    results = custody.verify_all(session)
    assert len(results) == 1
    assert results[0].ok is False
    assert results[0].actual_sha256 != results[0].expected_sha256


def test_verify_all_detects_missing_artifact(tmp_path):
    f = tmp_path / "gone.csv"
    f.write_text("x")
    session = AssessmentSession()
    custody.record_artifact(session, f)
    f.unlink()

    results = custody.verify_all(session)
    assert len(results) == 1
    assert results[0].ok is False
    assert results[0].actual_sha256 is None
    assert results[0].error is not None


def test_verify_all_empty_custody_log():
    session = AssessmentSession()
    assert custody.verify_all(session) == []


def test_manifest_detects_tampered_artifact(tmp_path):
    f = tmp_path / "report.html"
    f.write_text("<html>original</html>")
    session = AssessmentSession()
    entry = custody.record_artifact(session, f)

    # Simulate tampering after the hash was recorded.
    f.write_text("<html>TAMPERED</html>")
    assert custody.verify_artifact(f, entry.sha256) is False
