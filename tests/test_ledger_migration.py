import argparse
import glob
import hashlib
import json
import os
import sqlite3

import pytest

from prism import cli
from prism.identity import identify_analysis, identify_artifact
from prism.ledger import Ledger
from prism.ledger_migration import (
    LedgerMigrationError,
    V2_LEDGER_SCHEMA,
    ensure_current_ledger,
    inspect_ledger_schema,
    migrate_v2_to_v3,
)
from prism.registry import CLASS_SPECS, registry_payload


OLD_MODEL_COLUMNS = (
    "call_id", "analysis_id", "candidate_id", "class_id", "model_tier",
    "provider", "model", "model_version", "prompt_digest",
    "response_digest", "status", "tokens_in", "tokens_out", "cost_usd",
    "latency_sec", "escalated", "deterministic_validation", "created_at",
    "updated_at",
)
OLD_EVALUATION_COLUMNS = (
    "analysis_id", "truth_key", "class_id", "is_vulnerable", "discovered",
    "candidate_generated", "reasoned_vulnerable", "reported_vulnerable",
    "note", "created_at",
)


def _seed_current_ledger(tmp_path, name="coverage.sqlite"):
    repository = tmp_path / (name + "-repository")
    repository.mkdir()
    (repository / "app.py").write_text("print('migration')\n")
    artifact = identify_artifact(
        str(repository), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]},
        configuration={"migration-test": True},
        analyzer={"version": "migration-test"}, registry=registry_payload(),
        model_policy={"tier": "frontier"}, executor_policy={"name": "none"})
    path = tmp_path / name
    ledger = Ledger(str(path))
    ledger.create_analysis(analysis, artifact)
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, {"migration": "fixture"},
        applicable=True, applicability_evidence="fixture")
    member = ledger.add_universe_member(
        universe, "member:fixture", {"sir": "fixture"},
        evidence_digest="fixture-evidence", expected_candidates=1)
    candidate = ledger.declare_candidate(
        analysis.analysis_id, universe, member, 1,
        generator=CLASS_SPECS[1].detector, generator_version="v2-fixture",
        candidate_key="candidate:fixture", evidence_digest="candidate-evidence")
    ledger.record_model_call(
        call_id="attempt-b", analysis_id=analysis.analysis_id,
        candidate_id=candidate, class_id=1, primitive="taint-flow",
        attempt_number=1, model_tier="standard", provider="test",
        model="m", model_version="1", prompt_digest="prompt-1",
        status="timeout", tokens_in=11, cached_input_tokens=3,
        tokens_out=2, reasoning_tokens=1, cost_usd=0.01,
        latency_sec=0.1)
    ledger.record_model_call(
        call_id="attempt-a", analysis_id=analysis.analysis_id,
        candidate_id=candidate, class_id=1, primitive="query-structure",
        attempt_number=2, model_tier="frontier", provider="test",
        model="m", model_version="2", prompt_digest="prompt-2",
        response_digest="response-2", status="accepted", tokens_in=17,
        cached_input_tokens=5, tokens_out=4, reasoning_tokens=2,
        cost_usd=0.02, latency_sec=0.2, escalated=True,
        deterministic_validation="validated")
    ledger.record_evaluation_observation(
        analysis.analysis_id, truth_key="missed-at-discovery", class_id=1,
        is_vulnerable=True, discovered=False, candidate_generated=False,
        reasoned_vulnerable=False, reported_vulnerable=False,
        note="legacy miss")
    ledger.record_evaluation_observation(
        analysis.analysis_id, truth_key="reported-vulnerability", class_id=1,
        is_vulnerable=True, discovered=True, candidate_generated=True,
        reasoned_vulnerable=True, reported_vulnerable=True,
        note="legacy true positive")
    ledger.record_evaluation_observation(
        analysis.analysis_id, truth_key="reported-safe-unit", class_id=1,
        is_vulnerable=False, discovered=True, candidate_generated=True,
        reasoned_vulnerable=True, reported_vulnerable=True,
        note="legacy false positive")
    ledger.close()
    return path, repository, analysis.analysis_id, candidate


def _downgrade_fixture_to_v2(path):
    """Project a canonical v3 fixture into the exact historical v2 shape."""
    db = sqlite3.connect(str(path), isolation_level=None)
    try:
        db.execute("PRAGMA foreign_keys=OFF")
        db.execute("BEGIN IMMEDIATE")
        for trigger in (
                "no_delete_model_calls", "no_delete_evaluation_observations",
                "no_delete_evidence_packets", "no_delete_fixed_point_rounds"):
            db.execute("DROP TRIGGER " + trigger)
        db.execute("DROP INDEX model_attempt_by_candidate")
        db.execute("DROP INDEX evidence_by_candidate")

        db.execute("ALTER TABLE model_calls RENAME TO __fixture_v3_model_calls")
        db.execute("""
            CREATE TABLE model_calls (
                call_id TEXT PRIMARY KEY,
                analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
                candidate_id TEXT NOT NULL DEFAULT '',
                class_id INTEGER NOT NULL,
                model_tier TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                model_version TEXT NOT NULL,
                prompt_digest TEXT NOT NULL,
                response_digest TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                tokens_in INTEGER NOT NULL DEFAULT 0,
                tokens_out INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL NOT NULL DEFAULT 0,
                latency_sec REAL NOT NULL DEFAULT 0,
                escalated INTEGER NOT NULL DEFAULT 0,
                deterministic_validation TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        db.execute(
            "INSERT INTO model_calls(%s) SELECT %s FROM __fixture_v3_model_calls" %
            (",".join(OLD_MODEL_COLUMNS), ",".join(OLD_MODEL_COLUMNS)))
        db.execute("DROP TABLE __fixture_v3_model_calls")

        db.execute(
            "ALTER TABLE evaluation_observations "
            "RENAME TO __fixture_v3_evaluation_observations")
        db.execute("""
            CREATE TABLE evaluation_observations (
                analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
                truth_key TEXT NOT NULL,
                class_id INTEGER NOT NULL,
                is_vulnerable INTEGER NOT NULL,
                discovered INTEGER NOT NULL,
                candidate_generated INTEGER NOT NULL,
                reasoned_vulnerable INTEGER NOT NULL,
                reported_vulnerable INTEGER NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                PRIMARY KEY (analysis_id, truth_key)
            )
        """)
        db.execute(
            "INSERT INTO evaluation_observations(%s) SELECT %s "
            "FROM __fixture_v3_evaluation_observations" %
            (",".join(OLD_EVALUATION_COLUMNS),
             ",".join(OLD_EVALUATION_COLUMNS)))
        db.execute("DROP TABLE __fixture_v3_evaluation_observations")
        db.execute("DROP TABLE evidence_packets")
        db.execute("DROP TABLE fixed_point_rounds")
        for table in ("model_calls", "evaluation_observations"):
            db.execute(
                "CREATE TRIGGER no_delete_%s BEFORE DELETE ON %s BEGIN "
                "SELECT RAISE(ABORT, 'coverage ledger rows are append-only'); END" %
                (table, table))
        db.execute(
            "UPDATE metadata SET value=? WHERE key='schema'",
            (V2_LEDGER_SCHEMA,))
        db.execute("COMMIT")
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()


def _rows(path, table, columns):
    db = sqlite3.connect(str(path))
    try:
        return db.execute(
            "SELECT %s FROM %s ORDER BY 1,2" %
            (",".join(columns), table)).fetchall()
    finally:
        db.close()


def test_v2_to_v3_is_lossless_backed_up_and_deterministically_backfilled(tmp_path):
    path, _repository, _analysis_id, candidate = _seed_current_ledger(
        tmp_path, "coverage ? #.sqlite")
    _downgrade_fixture_to_v2(path)
    old_model = _rows(path, "model_calls", OLD_MODEL_COLUMNS)
    old_evaluation = _rows(path, "evaluation_observations", OLD_EVALUATION_COLUMNS)

    result = migrate_v2_to_v3(str(path))

    assert result.migrated is True
    assert result.from_schema == V2_LEDGER_SCHEMA
    assert result.to_schema == "prism-coverage-ledger/3"
    assert result.backup_path and os.path.isfile(result.backup_path)
    assert os.path.realpath(result.backup_path) != os.path.realpath(path)
    assert not os.path.exists(result.backup_path + "-wal")
    assert not os.path.exists(result.backup_path + "-shm")
    assert inspect_ledger_schema(result.backup_path) == V2_LEDGER_SCHEMA
    assert inspect_ledger_schema(str(path)) == "prism-coverage-ledger/3"
    assert _rows(result.backup_path, "model_calls", OLD_MODEL_COLUMNS) == old_model
    assert _rows(result.backup_path, "evaluation_observations",
                 OLD_EVALUATION_COLUMNS) == old_evaluation
    backup = sqlite3.connect(result.backup_path)
    try:
        assert backup.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='evidence_packets'").fetchone() is None
    finally:
        backup.close()

    with Ledger(str(path)) as ledger:
        calls = ledger._db.execute(
            "SELECT * FROM model_calls WHERE candidate_id=? "
            "ORDER BY attempt_number", (candidate,)).fetchall()
        assert [row["attempt_number"] for row in calls] == [1, 2]
        assert {row["primitive"] for row in calls} == {
            "+".join(CLASS_SPECS[1].primitives)}
        assert {row["evidence_packet_id"] for row in calls} == {None}
        assert {row["cached_input_tokens"] for row in calls} == {0}
        assert {row["reasoning_tokens"] for row in calls} == {0}
        evaluations = {
            row["truth_key"]: row for row in ledger._db.execute(
                "SELECT * FROM evaluation_observations")}
        assert evaluations["missed-at-discovery"]["failure_stage"] == \
            "UNIVERSE_DISCOVERY"
        assert evaluations["reported-safe-unit"]["failure_stage"] == \
            "UNATTRIBUTED_FALSE_POSITIVE"
        for row in evaluations.values():
            assert row["repository_processed"] == 1
            assert row["evidence_retrieved"] == row["candidate_generated"]
            assert row["adjudicated_vulnerable"] == row["reasoned_vulnerable"]
            assert row["runtime_required"] == 0
            assert row["runtime_generated"] == 0
            assert row["runtime_correct"] == 0
            assert row["truth_manifest_digest"] == ""
            assert row["truth_payload_digest"] == ""
        assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] == 0
        assert ledger._one(
            "SELECT COUNT(*) AS n FROM fixed_point_rounds")["n"] == 0

    # Re-running is an idempotent validation and does not create another backup.
    backups_before = set(glob.glob(str(path) + ".pre-v3.*.sqlite"))
    replay = migrate_v2_to_v3(str(path))
    assert replay.migrated is False
    assert replay.backup_path is None
    assert set(glob.glob(str(path) + ".pre-v3.*.sqlite")) == backups_before


def test_unknown_v2_columns_fail_closed_without_touching_source(tmp_path):
    path, _repository, _analysis_id, _candidate = _seed_current_ledger(tmp_path)
    _downgrade_fixture_to_v2(path)
    db = sqlite3.connect(str(path))
    db.execute("ALTER TABLE model_calls ADD COLUMN mystery TEXT")
    db.commit()
    db.close()

    with pytest.raises(LedgerMigrationError, match="unknown columns"):
        migrate_v2_to_v3(str(path))

    assert inspect_ledger_schema(str(path)) == V2_LEDGER_SCHEMA
    assert not glob.glob(str(path) + ".pre-v3.*.sqlite")
    db = sqlite3.connect(str(path))
    try:
        assert "mystery" in {
            row[1] for row in db.execute("PRAGMA table_info(model_calls)")}
        assert db.execute("SELECT COUNT(*) FROM model_calls").fetchone()[0] == 2
    finally:
        db.close()


def test_backfill_failure_rolls_back_source_and_retains_verified_v2_backup(tmp_path):
    path, _repository, analysis_id, _candidate = _seed_current_ledger(tmp_path)
    _downgrade_fixture_to_v2(path)
    db = sqlite3.connect(str(path))
    db.execute(
        "INSERT INTO model_calls VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("unknown-class", analysis_id, "", 999, "frontier", "test", "m",
         "1", "prompt", "", "timeout", 0, 0, 0.0, 0.0, 0, "",
         "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"))
    db.commit()
    db.close()

    with pytest.raises(
            LedgerMigrationError,
            match="unknown class.*verified v2 backup retained"):
        migrate_v2_to_v3(str(path))

    assert inspect_ledger_schema(str(path)) == V2_LEDGER_SCHEMA
    backups = glob.glob(str(path) + ".pre-v3.*.sqlite")
    assert len(backups) == 1
    assert inspect_ledger_schema(backups[0]) == V2_LEDGER_SCHEMA
    assert _rows(backups[0], "model_calls", OLD_MODEL_COLUMNS) == \
        _rows(path, "model_calls", OLD_MODEL_COLUMNS)


def test_cli_migrate_and_default_scan_compatibility_path(tmp_path, monkeypatch, capsys):
    explicit, _repository, _analysis_id, _candidate = _seed_current_ledger(
        tmp_path, "explicit.sqlite")
    _downgrade_fixture_to_v2(explicit)
    assert cli.main(["ledger", "migrate", str(explicit)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["migrated"] is True
    assert os.path.isfile(payload["backup_path"])

    state_root = tmp_path / "state"
    repository = tmp_path / "scan-target"
    repository.mkdir()
    (repository / "app.py").write_text("print('scan')\n")
    repo_key = hashlib.sha256(
        os.path.abspath(repository).encode()).hexdigest()[:24]
    default_path = state_root / "ledgers" / (repo_key + ".sqlite")
    default_path.parent.mkdir(parents=True)
    seeded, _, _, _ = _seed_current_ledger(tmp_path, "default-seed.sqlite")
    _downgrade_fixture_to_v2(seeded)
    os.replace(seeded, default_path)
    monkeypatch.setenv("PRISM_STATE_DIR", str(state_root))

    class CompileReached(Exception):
        pass

    def compile_after_compatibility(_repo, *, ledger_path, **_kwargs):
        assert os.path.realpath(ledger_path) == os.path.realpath(default_path)
        with Ledger(ledger_path):
            pass
        raise CompileReached

    monkeypatch.setattr(cli, "compile_repository", compile_after_compatibility)
    args = argparse.Namespace(
        repo=str(repository), out=None, ledger=None, cache=str(tmp_path / "cache"),
        classes=None, include=None, llm=None, no_prove=False,
        emit_harness=None, drop_below=0.12, verbose=False, top=40,
        fail_on=None, fail_on_investigative=False)
    with pytest.raises(CompileReached):
        cli._scan(args)
    err = capsys.readouterr().err
    assert "Migrated coverage ledger v2 -> v3" in err
    assert inspect_ledger_schema(str(default_path)) == "prism-coverage-ledger/3"
    assert len(glob.glob(str(default_path) + ".pre-v3.*.sqlite")) == 1


def test_ensure_current_ledger_rejects_unknown_schema(tmp_path):
    path, _repository, _analysis_id, _candidate = _seed_current_ledger(tmp_path)
    _downgrade_fixture_to_v2(path)
    db = sqlite3.connect(str(path))
    db.execute(
        "UPDATE metadata SET value='prism-coverage-ledger/2-custom' "
        "WHERE key='schema'")
    db.commit()
    db.close()
    with pytest.raises(LedgerMigrationError, match="incompatible"):
        ensure_current_ledger(str(path))
    assert not glob.glob(str(path) + ".pre-v3.*.sqlite")
