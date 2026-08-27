"""Explicit, lossless migrations for the durable coverage ledger.

The runtime :class:`prism.ledger.Ledger` deliberately refuses to open an old
schema.  Migration lives here so opening a ledger can never silently rewrite
the authority for completeness.  The sole supported transition is the
foundation ledger (v2) to the evidence-attributed ledger (v3).

The v2 shape is not duplicated as another hand-maintained SQL schema.  It is
derived from a freshly-created canonical v3 ledger by removing exactly the
columns and objects introduced in v3.  Any other difference fails closed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple

from .ledger import LEDGER_SCHEMA, Ledger
from .registry import CLASS_SPECS


V2_LEDGER_SCHEMA = "prism-coverage-ledger/2"

_MODEL_V3_COLUMNS = frozenset({
    "primitive",
    "attempt_number",
    "evidence_packet_id",
    "cached_input_tokens",
    "reasoning_tokens",
})
_EVALUATION_V3_COLUMNS = frozenset({
    "repository_processed",
    "evidence_retrieved",
    "adjudicated_vulnerable",
    "runtime_required",
    "runtime_generated",
    "runtime_correct",
    "failure_stage",
    "failure_reason",
    "truth_manifest_digest",
    "truth_payload_digest",
})
_V3_ONLY_TABLES = frozenset({"evidence_packets", "fixed_point_rounds"})
_V3_ONLY_INDEXES = frozenset({
    "evidence_by_candidate",
    "model_attempt_by_candidate",
})
_V3_ONLY_TRIGGERS = frozenset({
    "no_delete_evidence_packets", "no_delete_fixed_point_rounds"})


class LedgerMigrationError(RuntimeError):
    """The ledger cannot be safely migrated by the known, lossless path."""


@dataclass(frozen=True)
class LedgerMigrationResult:
    path: str
    from_schema: str
    to_schema: str
    migrated: bool
    backup_path: Optional[str]
    rows_by_table: Mapping[str, int]

    def dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "from_schema": self.from_schema,
            "to_schema": self.to_schema,
            "migrated": self.migrated,
            "backup_path": self.backup_path,
            "rows_by_table": dict(self.rows_by_table),
        }


@dataclass(frozen=True)
class _Column:
    name: str
    declared_type: str
    not_null: int
    default: Optional[str]
    primary_key_position: int


@dataclass(frozen=True)
class _CanonicalCatalog:
    tables: Mapping[str, str]
    columns: Mapping[str, Tuple[_Column, ...]]
    foreign_keys: Mapping[str, Tuple[Tuple[Any, ...], ...]]
    indexes: Mapping[str, str]
    index_columns: Mapping[str, Tuple[Tuple[int, int, str], ...]]
    triggers: Mapping[str, str]


def _quote(identifier: str) -> str:
    if not identifier or "\x00" in identifier:
        raise LedgerMigrationError("invalid SQLite identifier")
    return '"' + identifier.replace('"', '""') + '"'


def _read_only_uri(path: str) -> str:
    """Build an escaped SQLite URI for paths containing ``?``, ``#`` or spaces."""
    return Path(os.path.abspath(path)).as_uri() + "?mode=ro"


def _columns(db: sqlite3.Connection, table: str) -> Tuple[_Column, ...]:
    return tuple(
        _Column(str(row[1]), str(row[2]), int(row[3]), row[4], int(row[5]))
        for row in db.execute("PRAGMA table_info(%s)" % _quote(table))
    )


def _foreign_keys(db: sqlite3.Connection,
                  table: str) -> Tuple[Tuple[Any, ...], ...]:
    # SQLite's numeric FK id can be renumbered when one v3 FK is removed.  The
    # remaining semantic tuple is stable and is what migration relies on.
    rows = []
    for row in db.execute("PRAGMA foreign_key_list(%s)" % _quote(table)):
        rows.append((int(row[1]), str(row[2]), str(row[3]), str(row[4]),
                     str(row[5]), str(row[6]), str(row[7])))
    return tuple(sorted(rows))


def _named_sql(db: sqlite3.Connection, kind: str) -> Dict[str, str]:
    return {
        str(row[0]): str(row[1])
        for row in db.execute(
            "SELECT name,sql FROM sqlite_master WHERE type=? "
            "AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL ORDER BY name",
            (kind,))
    }


@lru_cache(maxsize=1)
def _canonical_catalog() -> _CanonicalCatalog:
    ledger = Ledger(":memory:")
    try:
        db = ledger._db
        tables = _named_sql(db, "table")
        indexes = _named_sql(db, "index")
        return _CanonicalCatalog(
            tables=tables,
            columns={name: _columns(db, name) for name in tables},
            foreign_keys={name: _foreign_keys(db, name) for name in tables},
            indexes=indexes,
            index_columns={
                name: tuple((int(row[0]), int(row[1]), str(row[2]))
                            for row in db.execute(
                                "PRAGMA index_info(%s)" % _quote(name)))
                for name in indexes
            },
            triggers=_named_sql(db, "trigger"),
        )
    finally:
        ledger.close()


def _expected_columns(version: str) -> Mapping[str, Tuple[_Column, ...]]:
    canonical = _canonical_catalog()
    if version == LEDGER_SCHEMA:
        return canonical.columns
    if version != V2_LEDGER_SCHEMA:
        raise LedgerMigrationError("unsupported expected ledger schema %r" % version)
    out: Dict[str, Tuple[_Column, ...]] = {}
    for table, columns in canonical.columns.items():
        if table in _V3_ONLY_TABLES:
            continue
        removed = (_MODEL_V3_COLUMNS if table == "model_calls" else
                   _EVALUATION_V3_COLUMNS if table == "evaluation_observations"
                   else frozenset())
        out[table] = tuple(column for column in columns
                           if column.name not in removed)
    return out


def _expected_foreign_keys(version: str) -> Mapping[str, Tuple[Tuple[Any, ...], ...]]:
    canonical = _canonical_catalog()
    if version == LEDGER_SCHEMA:
        return canonical.foreign_keys
    out = {
        table: keys for table, keys in canonical.foreign_keys.items()
        if table not in _V3_ONLY_TABLES
    }
    out["model_calls"] = tuple(
        key for key in out["model_calls"] if key[2] != "evidence_packet_id")
    return out


def _schema_value(db: sqlite3.Connection) -> Optional[str]:
    metadata = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'"
    ).fetchone()
    if not metadata:
        return None
    try:
        row = db.execute(
            "SELECT value FROM metadata WHERE key='schema'").fetchone()
    except sqlite3.DatabaseError as exc:
        raise LedgerMigrationError("ledger metadata table is malformed") from exc
    return str(row[0]) if row else None


def inspect_ledger_schema(path: str) -> Optional[str]:
    """Return the declared ledger schema without creating or changing a file.

    ``None`` is returned only for an absent or completely empty database.  A
    non-empty SQLite database without canonical metadata is rejected.
    """
    if path == ":memory:" or not os.path.exists(path):
        return None
    if not os.path.isfile(path):
        raise LedgerMigrationError("coverage ledger is not a regular file: %s" % path)
    real_path = os.path.realpath(os.path.abspath(path))
    try:
        db = sqlite3.connect(_read_only_uri(real_path), uri=True, timeout=30)
        try:
            tables = [str(row[0]) for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'")]
            value = _schema_value(db)
            if value is None and tables:
                raise LedgerMigrationError(
                    "non-empty coverage ledger has no schema metadata")
            return value
        finally:
            db.close()
    except LedgerMigrationError:
        raise
    except sqlite3.DatabaseError as exc:
        raise LedgerMigrationError(
            "coverage ledger is not a readable SQLite database: %s" % path) from exc


def _validate_shape(db: sqlite3.Connection, version: str) -> None:
    declared = _schema_value(db)
    if declared != version:
        raise LedgerMigrationError(
            "coverage ledger declares %r, expected %r" % (declared, version))

    canonical = _canonical_catalog()
    expected_columns = _expected_columns(version)
    actual_tables = set(_named_sql(db, "table"))
    expected_tables = set(expected_columns)
    if actual_tables != expected_tables:
        raise LedgerMigrationError(
            "unknown ledger tables: missing=%r extra=%r" %
            (sorted(expected_tables - actual_tables),
             sorted(actual_tables - expected_tables)))
    views = _named_sql(db, "view")
    if views:
        raise LedgerMigrationError(
            "unknown ledger views are not migration-safe: %r" % sorted(views))

    for table in sorted(expected_tables):
        actual = _columns(db, table)
        expected = expected_columns[table]
        if actual != expected:
            actual_names = [column.name for column in actual]
            expected_names = [column.name for column in expected]
            raise LedgerMigrationError(
                "unknown columns or column definitions in %s: expected=%r actual=%r" %
                (table, expected_names, actual_names))
        actual_fks = _foreign_keys(db, table)
        expected_fks = _expected_foreign_keys(version)[table]
        if actual_fks != expected_fks:
            raise LedgerMigrationError(
                "unknown foreign-key definition in ledger table %s" % table)

    actual_indexes = _named_sql(db, "index")
    expected_index_names = set(canonical.indexes)
    if version == V2_LEDGER_SCHEMA:
        expected_index_names -= _V3_ONLY_INDEXES
    if set(actual_indexes) != expected_index_names:
        raise LedgerMigrationError(
            "unknown ledger indexes: missing=%r extra=%r" %
            (sorted(expected_index_names - set(actual_indexes)),
             sorted(set(actual_indexes) - expected_index_names)))
    for name in sorted(expected_index_names):
        actual_columns = tuple(
            (int(row[0]), int(row[1]), str(row[2]))
            for row in db.execute("PRAGMA index_info(%s)" % _quote(name)))
        if actual_columns != canonical.index_columns[name]:
            raise LedgerMigrationError(
                "unknown definition for ledger index %s" % name)

    actual_triggers = _named_sql(db, "trigger")
    expected_trigger_names = set(canonical.triggers)
    if version == V2_LEDGER_SCHEMA:
        expected_trigger_names -= _V3_ONLY_TRIGGERS
    if set(actual_triggers) != expected_trigger_names:
        raise LedgerMigrationError(
            "unknown ledger triggers: missing=%r extra=%r" %
            (sorted(expected_trigger_names - set(actual_triggers)),
             sorted(set(actual_triggers) - expected_trigger_names)))

    integrity = db.execute("PRAGMA integrity_check").fetchone()
    if not integrity or str(integrity[0]).lower() != "ok":
        raise LedgerMigrationError("coverage ledger failed SQLite integrity_check")
    foreign_key_errors = list(db.execute("PRAGMA foreign_key_check"))
    if foreign_key_errors:
        raise LedgerMigrationError(
            "coverage ledger contains foreign-key violations")


def _json_scalar(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"$bytes": base64.b64encode(value).decode("ascii")}
    if isinstance(value, float):
        return {"$float": value.hex()}
    return value


def _row_projections(
        db: sqlite3.Connection,
        columns_by_table: Mapping[str, Sequence[_Column]],
        tables: Optional[Iterable[str]] = None) -> Mapping[str, Tuple[int, str]]:
    """Content commitments over every legacy row and legacy column."""
    out: Dict[str, Tuple[int, str]] = {}
    selected = sorted(tables if tables is not None else columns_by_table)
    for table in selected:
        columns = tuple(columns_by_table[table])
        names = [column.name for column in columns]
        primary = [column.name for column in sorted(
            (column for column in columns if column.primary_key_position),
            key=lambda column: column.primary_key_position)]
        order = primary or names
        sql = "SELECT %s FROM %s ORDER BY %s" % (
            ",".join(_quote(name) for name in names), _quote(table),
            ",".join(_quote(name) for name in order))
        digest = hashlib.sha256()
        count = 0
        for row in db.execute(sql):
            encoded = json.dumps(
                [_json_scalar(value) for value in row],
                ensure_ascii=False, separators=(",", ":"),
                sort_keys=True).encode("utf-8")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
            count += 1
        out[table] = (count, digest.hexdigest())
    return out


def _unique_backup_path(path: str) -> str:
    directory = os.path.dirname(path)
    basename = os.path.basename(path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    prefix = "%s.pre-v3.%s.%s." % (basename, stamp, uuid.uuid4().hex[:12])
    fd, backup_path = tempfile.mkstemp(
        prefix=prefix, suffix=".sqlite", dir=directory)
    os.close(fd)
    return backup_path


def _fsync_directory(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _backup_locked_source(source_path: str, backup_path: str,
                          expected_rows: Mapping[str, Tuple[int, str]]) -> None:
    source = sqlite3.connect(
        _read_only_uri(source_path), uri=True, timeout=30)
    destination = sqlite3.connect(backup_path, timeout=30)
    try:
        source.backup(destination)
        destination.commit()
        mode = destination.execute("PRAGMA journal_mode=DELETE").fetchone()
        if not mode or str(mode[0]).lower() != "delete":
            raise LedgerMigrationError(
                "could not make the recovery backup a standalone SQLite file")
    finally:
        destination.close()
        source.close()
    backup = sqlite3.connect(
        _read_only_uri(backup_path), uri=True, timeout=30)
    try:
        _validate_shape(backup, V2_LEDGER_SCHEMA)
        actual_rows = _row_projections(backup, _expected_columns(V2_LEDGER_SCHEMA))
        if actual_rows != expected_rows:
            raise LedgerMigrationError(
                "consistent backup does not match the locked source")
    finally:
        backup.close()
    # mkstemp intentionally leaves the recovery artifact owner-only (0600),
    # even when the live ledger was more permissive.
    _fsync_directory(os.path.dirname(backup_path))


def _validate_boolean(value: Any, context: str) -> int:
    if value not in (0, 1):
        raise LedgerMigrationError(
            "%s contains a non-boolean legacy value %r" % (context, value))
    return int(value)


def _backfill_model_calls(db: sqlite3.Connection,
                          rows: Sequence[sqlite3.Row]) -> None:
    attempts: Dict[Tuple[str, str, int], int] = {}
    ordered = sorted(
        rows,
        key=lambda row: (str(row["analysis_id"]), str(row["candidate_id"]),
                         int(row["class_id"]), str(row["created_at"]),
                         str(row["call_id"])))
    insert = (
        "INSERT INTO model_calls("
        "call_id,analysis_id,candidate_id,class_id,primitive,attempt_number,"
        "evidence_packet_id,model_tier,provider,model,model_version,"
        "prompt_digest,response_digest,status,tokens_in,cached_input_tokens,"
        "tokens_out,reasoning_tokens,cost_usd,latency_sec,escalated,"
        "deterministic_validation,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    for row in ordered:
        class_id = int(row["class_id"])
        spec = CLASS_SPECS.get(class_id)
        if spec is None:
            raise LedgerMigrationError(
                "model call %s references unknown class %s" %
                (row["call_id"], class_id))
        candidate_id = str(row["candidate_id"])
        key = (str(row["analysis_id"]), candidate_id, class_id)
        attempts[key] = attempts.get(key, 0) + 1
        if candidate_id:
            target = db.execute(
                "SELECT analysis_id,class_id FROM candidates WHERE candidate_id=?",
                (candidate_id,)).fetchone()
            if (not target or str(target[0]) != str(row["analysis_id"]) or
                    int(target[1]) != class_id):
                raise LedgerMigrationError(
                    "model call %s has inconsistent candidate attribution" %
                    row["call_id"])
        primitive = "+".join(spec.primitives)
        if not primitive:
            raise LedgerMigrationError(
                "class %s has no canonical primitive for model-call backfill" %
                class_id)
        db.execute(insert, (
            row["call_id"], row["analysis_id"], candidate_id, class_id,
            primitive, attempts[key], None, row["model_tier"], row["provider"],
            row["model"], row["model_version"], row["prompt_digest"],
            row["response_digest"], row["status"], row["tokens_in"], 0,
            row["tokens_out"], 0, row["cost_usd"], row["latency_sec"],
            row["escalated"], row["deterministic_validation"],
            row["created_at"], row["updated_at"]))


def _failure_stage(row: sqlite3.Row) -> str:
    vulnerable = bool(row["is_vulnerable"])
    reported = bool(row["reported_vulnerable"])
    if vulnerable and not reported:
        if not row["discovered"]:
            return "UNIVERSE_DISCOVERY"
        if not row["candidate_generated"]:
            return "CANDIDATE_GENERATION"
        if not row["reasoned_vulnerable"]:
            return "REASONING"
        return "REPORTING"
    if not vulnerable and reported:
        return "UNATTRIBUTED_FALSE_POSITIVE"
    return ""


def _backfill_evaluations(db: sqlite3.Connection,
                          rows: Sequence[sqlite3.Row]) -> None:
    insert = (
        "INSERT INTO evaluation_observations("
        "analysis_id,truth_key,class_id,is_vulnerable,repository_processed,"
        "discovered,candidate_generated,evidence_retrieved,reasoned_vulnerable,"
        "adjudicated_vulnerable,runtime_required,runtime_generated,"
        "runtime_correct,reported_vulnerable,failure_stage,failure_reason,"
        "truth_manifest_digest,truth_payload_digest,note,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    for row in sorted(rows, key=lambda item: (
            str(item["analysis_id"]), str(item["truth_key"]))):
        class_id = int(row["class_id"])
        if class_id not in CLASS_SPECS:
            raise LedgerMigrationError(
                "evaluation %s references unknown class %s" %
                (row["truth_key"], class_id))
        vulnerable = _validate_boolean(
            row["is_vulnerable"], "evaluation %s" % row["truth_key"])
        discovered = _validate_boolean(
            row["discovered"], "evaluation %s" % row["truth_key"])
        generated = _validate_boolean(
            row["candidate_generated"], "evaluation %s" % row["truth_key"])
        reasoned = _validate_boolean(
            row["reasoned_vulnerable"], "evaluation %s" % row["truth_key"])
        reported = _validate_boolean(
            row["reported_vulnerable"], "evaluation %s" % row["truth_key"])
        if (reported and not reasoned) or (reasoned and not generated) or (
                generated and not discovered):
            raise LedgerMigrationError(
                "evaluation %s violates legacy stage monotonicity" %
                row["truth_key"])
        db.execute(insert, (
            row["analysis_id"], row["truth_key"], class_id, vulnerable, 1,
            discovered, generated, generated, reasoned, reasoned, 0, 0, 0,
            reported, _failure_stage(row), "", "", "", row["note"],
            row["created_at"]))


def _execute_canonical_object(db: sqlite3.Connection, kind: str,
                              name: str) -> None:
    catalog = _canonical_catalog()
    source = ({"table": catalog.tables, "index": catalog.indexes,
               "trigger": catalog.triggers}[kind]).get(name)
    if not source:
        raise LedgerMigrationError(
            "canonical v3 %s %s is unavailable" % (kind, name))
    db.execute(source)


def _apply_v2_to_v3(db: sqlite3.Connection) -> None:
    legacy_model = "__prism_v2_model_calls"
    legacy_evaluation = "__prism_v2_evaluation_observations"
    for name in (legacy_model, legacy_evaluation):
        if db.execute(
                "SELECT 1 FROM sqlite_master WHERE name=?", (name,)).fetchone():
            raise LedgerMigrationError(
                "reserved migration object already exists: %s" % name)

    model_rows = list(db.execute(
        "SELECT * FROM model_calls ORDER BY analysis_id,candidate_id,class_id,"
        "created_at,call_id"))
    evaluation_rows = list(db.execute(
        "SELECT * FROM evaluation_observations ORDER BY analysis_id,truth_key"))

    db.execute("ALTER TABLE model_calls RENAME TO %s" % _quote(legacy_model))
    db.execute("ALTER TABLE evaluation_observations RENAME TO %s" %
               _quote(legacy_evaluation))
    _execute_canonical_object(db, "table", "evidence_packets")
    _execute_canonical_object(db, "table", "fixed_point_rounds")
    _execute_canonical_object(db, "table", "model_calls")
    _execute_canonical_object(db, "table", "evaluation_observations")

    _backfill_model_calls(db, model_rows)
    _backfill_evaluations(db, evaluation_rows)

    # DROP TABLE does not execute row DELETE triggers.  These are the only two
    # rebuilt tables; every other v2 table remains physically untouched.
    db.execute("DROP TABLE %s" % _quote(legacy_model))
    db.execute("DROP TABLE %s" % _quote(legacy_evaluation))
    for name in sorted(_V3_ONLY_INDEXES):
        _execute_canonical_object(db, "index", name)
    for name in sorted(_V3_ONLY_TRIGGERS | {
            "no_delete_model_calls", "no_delete_evaluation_observations"}):
        _execute_canonical_object(db, "trigger", name)

    changed = db.execute(
        "UPDATE metadata SET value=? WHERE key='schema' AND value=?",
        (LEDGER_SCHEMA, V2_LEDGER_SCHEMA))
    if changed.rowcount != 1:
        raise LedgerMigrationError("ledger schema metadata changed during migration")


def migrate_v2_to_v3(path: str) -> LedgerMigrationResult:
    """Migrate one exact v2 ledger and return its immutable backup location.

    A SQLite online backup is made while an ``IMMEDIATE`` transaction prevents
    concurrent writers.  The backup is validated against a row commitment
    before any source schema change.  Migration and post-migration validation
    run in that same transaction.  On error the source rolls back; a verified
    v2 backup is retained for recovery.
    """
    if LEDGER_SCHEMA != "prism-coverage-ledger/3":
        raise LedgerMigrationError(
            "this migration supports v3 only; runtime schema is %r" %
            LEDGER_SCHEMA)
    if path == ":memory:" or not os.path.exists(path):
        raise LedgerMigrationError("coverage ledger does not exist: %s" % path)
    if not os.path.isfile(path):
        raise LedgerMigrationError("coverage ledger is not a regular file: %s" % path)
    real_path = os.path.realpath(os.path.abspath(path))
    declared = inspect_ledger_schema(real_path)
    if declared == LEDGER_SCHEMA:
        # v3 intentionally permits additive authority tables.  Opening through
        # the canonical Ledger creates only those known ``IF NOT EXISTS``
        # objects before the exact catalog validation below.
        Ledger(real_path).close()
        db = sqlite3.connect(_read_only_uri(real_path), uri=True, timeout=30)
        try:
            _validate_shape(db, LEDGER_SCHEMA)
            rows = {name: value[0] for name, value in _row_projections(
                db, _expected_columns(LEDGER_SCHEMA)).items()}
        finally:
            db.close()
        return LedgerMigrationResult(
            path=real_path, from_schema=LEDGER_SCHEMA,
            to_schema=LEDGER_SCHEMA, migrated=False, backup_path=None,
            rows_by_table=rows)
    if declared != V2_LEDGER_SCHEMA:
        raise LedgerMigrationError(
            "coverage ledger schema %r has no supported migration to %r" %
            (declared, LEDGER_SCHEMA))

    db = sqlite3.connect(real_path, isolation_level=None, timeout=30)
    db.row_factory = sqlite3.Row
    backup_path: Optional[str] = None
    backup_verified = False
    try:
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        _validate_shape(db, V2_LEDGER_SCHEMA)
        old_columns = _expected_columns(V2_LEDGER_SCHEMA)
        before = _row_projections(db, old_columns)
        preserved_tables = set(old_columns) - {"metadata"}
        preserved_before = {
            name: before[name] for name in sorted(preserved_tables)}
        metadata_before = list(db.execute(
            "SELECT key,value FROM metadata WHERE key<>'schema' ORDER BY key"))

        backup_path = _unique_backup_path(real_path)
        try:
            _backup_locked_source(real_path, backup_path, before)
            backup_verified = True
        except Exception:
            if os.path.exists(backup_path):
                os.unlink(backup_path)
            backup_path = None
            raise

        _apply_v2_to_v3(db)
        after = _row_projections(db, old_columns, preserved_tables)
        metadata_after = list(db.execute(
            "SELECT key,value FROM metadata WHERE key<>'schema' ORDER BY key"))
        if after != preserved_before or metadata_after != metadata_before:
            raise LedgerMigrationError(
                "legacy row commitment changed during migration")
        evidence_count = int(db.execute(
            "SELECT COUNT(*) FROM evidence_packets").fetchone()[0])
        if evidence_count:
            raise LedgerMigrationError(
                "v2 migration unexpectedly synthesized evidence packet rows")
        round_count = int(db.execute(
            "SELECT COUNT(*) FROM fixed_point_rounds").fetchone()[0])
        if round_count:
            raise LedgerMigrationError(
                "v2 migration unexpectedly synthesized fixed-point round rows")
        _validate_shape(db, LEDGER_SCHEMA)
        db.execute("COMMIT")
        rows = {name: value[0] for name, value in before.items()}
        rows["evidence_packets"] = 0
        rows["fixed_point_rounds"] = 0
        return LedgerMigrationResult(
            path=real_path, from_schema=V2_LEDGER_SCHEMA,
            to_schema=LEDGER_SCHEMA, migrated=True, backup_path=backup_path,
            rows_by_table=rows)
    except Exception as exc:
        if db.in_transaction:
            db.execute("ROLLBACK")
        if isinstance(exc, LedgerMigrationError):
            if backup_verified and backup_path:
                raise LedgerMigrationError(
                    "%s; source was rolled back and verified v2 backup "
                    "retained at %s" % (exc, backup_path)) from exc
            raise
        raise LedgerMigrationError(
            "coverage ledger migration failed; source was rolled back%s" %
            (" and verified backup retained at %s" % backup_path
             if backup_verified and backup_path else "")) from exc
    finally:
        db.close()


def ensure_current_ledger(path: str) -> Optional[LedgerMigrationResult]:
    """Prepare a CLI ledger path without weakening ``Ledger`` fail-closed I/O.

    Missing and empty paths are left for :class:`Ledger` to initialize.  Exact
    v2 ledgers are backed up and migrated.  Exact v3 ledgers are left alone;
    every unknown or partial shape is rejected.
    """
    declared = inspect_ledger_schema(path)
    if declared is None:
        return None
    if declared not in {V2_LEDGER_SCHEMA, LEDGER_SCHEMA}:
        raise LedgerMigrationError(
            "coverage ledger schema %r is incompatible with %r" %
            (declared, LEDGER_SCHEMA))
    result = migrate_v2_to_v3(path)
    return result if result.migrated else None


__all__ = [
    "LedgerMigrationError",
    "LedgerMigrationResult",
    "V2_LEDGER_SCHEMA",
    "ensure_current_ledger",
    "inspect_ledger_schema",
    "migrate_v2_to_v3",
]
