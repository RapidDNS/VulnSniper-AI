# database.py
"""数据持久化模块（Database Handler）
使用 SQLite（SQLAlchemy）实现线程安全的写入与查询。
"""

import json
import threading
from pathlib import Path
from typing import Any, Dict

from sqlalchemy import (
    create_engine,
    MetaData,
    Table,
    Column,
    Integer,
    String,
    Float,
    Boolean,
    Text,
    text as sql_text,
)
from sqlalchemy.orm import sessionmaker

from config import PROJECT_NAME

# SQLite 数据库文件路径将在工作空间创建时确定，后续通过 set_db_path 初始化
_db_path: Path = None
_engine = None
_Session = None
_metadata = MetaData()
_lock = threading.Lock()

# 表定义（延迟绑定到 engine）
vuln_table = Table(
    "vulnerabilities",
    _metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("project", String, nullable=False),
    Column("analysis_status", String, nullable=True),
    Column("rule_id", String, nullable=True),
    Column("rule_name", String, nullable=True),
    Column("rule_level", String, nullable=True),
    Column("rule_precision", String, nullable=True),
    Column("rule_security_severity", Float, nullable=True),
    Column("issue_family", String, nullable=True),
    Column("input_kind", String, nullable=True),
    Column("input_tier", String, nullable=True),
    Column("recovery_status", String, nullable=True),
    Column("recovery_score", Integer, nullable=True),
    Column("recommended_scan_mode", String, nullable=True),
    Column("query_profile_recommendation", String, nullable=True),
    Column("path_category", String, nullable=True),
    Column("boundary_decision", String, nullable=True),
    Column("boundary_reason", String, nullable=True),
    Column("is_minified", Boolean, nullable=True),
    Column("is_third_party", Boolean, nullable=True),
    Column("is_generated", Boolean, nullable=True),
    Column("vuln_type", String, nullable=False),
    Column("severity", String, nullable=False),
    Column("file_path", String, nullable=False),
    Column("exploitable", Boolean, nullable=False),
    Column("confidence_score", Integer, nullable=False),
    Column("reasoning_chain", Text, nullable=False),
    Column("poc", Text, nullable=True),
    Column("verification_status", String, nullable=True),
    Column("verification_method", String, nullable=True),
    Column("verification_confidence", Integer, nullable=True),
    Column("verification_summary", Text, nullable=True),
    Column("verification_evidence", Text, nullable=True),
    Column("local_repro", Text, nullable=True),
    Column("verified_at", String, nullable=True),
    Column("pre_ai_ignored_reason", String, nullable=True),
    Column("dedup_group_key", String, nullable=True),
    Column("dedup_count", Integer, nullable=True),
    Column("content_hash", String, nullable=True),
    Column("sink_signature", String, nullable=True),
    Column("lib_fingerprint", String, nullable=True),
    Column("artifact_kind", String, nullable=True),
    Column("cluster_key", String, nullable=True),
    Column("cluster_count", Integer, nullable=True),
    Column("fact_pack", Text, nullable=True),
    Column("qualification", Text, nullable=True),
)

api_endpoint_table = Table(
    "api_endpoints",
    _metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("project", String, nullable=False),
    Column("method", String, nullable=False),
    Column("url", String, nullable=False),
    Column("base_url", String, nullable=True),
    Column("path", String, nullable=True),
    Column("resolution", String, nullable=True),
    Column("auth_signals", Text, nullable=True),
    Column("query_params", Text, nullable=True),
    Column("body_fields", Text, nullable=True),
    Column("param_sources", Text, nullable=True),
    Column("response_field_signals", Text, nullable=True),
    Column("test_hints", Text, nullable=True),
    Column("source_kinds", Text, nullable=True),
    Column("sources", Text, nullable=True),
)

dependency_table = Table(
    "dependencies",
    _metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("project", String, nullable=False),
    Column("package_name", String, nullable=False),
    Column("package_version", String, nullable=True),
    Column("version_confidence", String, nullable=True),
    Column("is_runtime_dependency", Boolean, nullable=True),
    Column("detection_sources", Text, nullable=True),
    Column("evidence", Text, nullable=True),
    Column("usage_count", Integer, nullable=True),
    Column("usage_evidence", Text, nullable=True),
)

dependency_advisory_table = Table(
    "dependency_advisories",
    _metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("project", String, nullable=False),
    Column("package_name", String, nullable=False),
    Column("package_version", String, nullable=True),
    Column("advisory_id", String, nullable=True),
    Column("advisory_source", String, nullable=True),
    Column("severity", String, nullable=True),
    Column("summary", Text, nullable=True),
    Column("affected_versions", Text, nullable=True),
    Column("match_confidence", String, nullable=True),
)


def init_db(db_file: Path) -> None:
    """在指定路径初始化 SQLite 数据库（若不存在则创建），并创建表结构。"""
    global _db_path, _engine, _Session
    _db_path = db_file
    _engine = create_engine(f"sqlite:///{db_file}", echo=False, future=True)
    _Session = sessionmaker(bind=_engine, future=True)
    # 创建表（若已存在则跳过）
    _metadata.create_all(_engine)
    _ensure_sqlite_columns()


def _ensure_sqlite_columns() -> None:
    if _engine is None:
        return
    engine = _engine
    table_columns = {
        "vulnerabilities": {
            "verification_status": "TEXT",
            "verification_method": "TEXT",
            "verification_confidence": "INTEGER",
            "verification_summary": "TEXT",
            "verification_evidence": "TEXT",
            "local_repro": "TEXT",
            "verified_at": "TEXT",
            "content_hash": "TEXT",
            "sink_signature": "TEXT",
            "lib_fingerprint": "TEXT",
            "artifact_kind": "TEXT",
            "cluster_key": "TEXT",
            "cluster_count": "INTEGER",
            "fact_pack": "TEXT",
            "qualification": "TEXT",
        },
        "api_endpoints": {
            "response_field_signals": "TEXT",
            "test_hints": "TEXT",
        }
    }
    with engine.begin() as conn:
        for table_name, columns in table_columns.items():
            try:
                existing = {
                    row[1]
                    for row in conn.execute(sql_text(f"PRAGMA table_info({table_name})")).fetchall()
                }
            except Exception:
                continue
            for col_name, col_type in columns.items():
                if col_name in existing:
                    continue
                try:
                    conn.execute(sql_text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"))
                except Exception:
                    continue


def get_session():
    if _Session is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    return _Session()


def _json_text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def insert_vulnerability(record: Dict[str, Any]) -> None:
    """线程安全地向数据库插入一条漏洞记录。record 必须包含表中所有非可空字段。"""
    with _lock:
        session = get_session()
        try:
            ins = vuln_table.insert().values(
                project=record.get("project", PROJECT_NAME),
                analysis_status=record.get("analysis_status"),
                rule_id=record.get("rule_id"),
                rule_name=record.get("rule_name"),
                rule_level=record.get("rule_level"),
                rule_precision=record.get("rule_precision"),
                rule_security_severity=record.get("rule_security_severity"),
                issue_family=record.get("issue_family"),
                input_kind=record.get("input_kind"),
                input_tier=record.get("input_tier"),
                recovery_status=record.get("recovery_status"),
                recovery_score=record.get("recovery_score"),
                recommended_scan_mode=record.get("recommended_scan_mode"),
                query_profile_recommendation=record.get("query_profile_recommendation"),
                path_category=record.get("path_category"),
                boundary_decision=record.get("boundary_decision"),
                boundary_reason=record.get("boundary_reason"),
                is_minified=record.get("is_minified"),
                is_third_party=record.get("is_third_party"),
                is_generated=record.get("is_generated"),
                vuln_type=record["vuln_type"],
                severity=record["severity"],
                file_path=record["file_path"],
                exploitable=record["exploitable"],
                confidence_score=record["confidence_score"],
                reasoning_chain=record["reasoning_chain"],
                poc=record.get("poc", ""),
                verification_status=record.get("verification_status"),
                verification_method=record.get("verification_method"),
                verification_confidence=record.get("verification_confidence"),
                verification_summary=record.get("verification_summary"),
                verification_evidence=record.get("verification_evidence"),
                local_repro=record.get("local_repro"),
                verified_at=record.get("verified_at"),
                pre_ai_ignored_reason=record.get("pre_ai_ignored_reason"),
                dedup_group_key=record.get("dedup_group_key"),
                dedup_count=record.get("dedup_count"),
                content_hash=record.get("content_hash"),
                sink_signature=record.get("sink_signature"),
                lib_fingerprint=record.get("lib_fingerprint"),
                artifact_kind=record.get("artifact_kind"),
                cluster_key=record.get("cluster_key"),
                cluster_count=record.get("cluster_count"),
                fact_pack=_json_text(record.get("fact_pack")),
                qualification=_json_text(record.get("qualification")),
            )
            session.execute(ins)
            session.commit()
        finally:
            session.close()


def insert_api_endpoint(record: Dict[str, Any]) -> None:
    with _lock:
        session = get_session()
        try:
            ins = api_endpoint_table.insert().values(
                project=record.get("project", PROJECT_NAME),
                method=record.get("method", ""),
                url=record.get("url", ""),
                base_url=record.get("base_url"),
                path=record.get("path"),
                resolution=record.get("resolution"),
                auth_signals=record.get("auth_signals"),
                query_params=record.get("query_params"),
                body_fields=record.get("body_fields"),
                param_sources=record.get("param_sources"),
                response_field_signals=record.get("response_field_signals"),
                test_hints=record.get("test_hints"),
                source_kinds=record.get("source_kinds"),
                sources=record.get("sources"),
            )
            session.execute(ins)
            session.commit()
        finally:
            session.close()


def insert_dependency(record: Dict[str, Any]) -> None:
    with _lock:
        session = get_session()
        try:
            ins = dependency_table.insert().values(
                project=record.get("project", PROJECT_NAME),
                package_name=record.get("package_name", ""),
                package_version=record.get("package_version"),
                version_confidence=record.get("version_confidence"),
                is_runtime_dependency=record.get("is_runtime_dependency"),
                detection_sources=record.get("detection_sources"),
                evidence=record.get("evidence"),
                usage_count=record.get("usage_count"),
                usage_evidence=record.get("usage_evidence"),
            )
            session.execute(ins)
            session.commit()
        finally:
            session.close()


def insert_dependency_advisory(record: Dict[str, Any]) -> None:
    with _lock:
        session = get_session()
        try:
            ins = dependency_advisory_table.insert().values(
                project=record.get("project", PROJECT_NAME),
                package_name=record.get("package_name", ""),
                package_version=record.get("package_version"),
                advisory_id=record.get("advisory_id"),
                advisory_source=record.get("advisory_source"),
                severity=record.get("severity"),
                summary=record.get("summary"),
                affected_versions=record.get("affected_versions"),
                match_confidence=record.get("match_confidence"),
            )
            session.execute(ins)
            session.commit()
        finally:
            session.close()


def fetch_all() -> list[Dict[str, Any]]:
    """返回所有漏洞记录，供报告生成使用。"""
    session = get_session()
    try:
        result = session.execute(vuln_table.select())
        return [dict(row) for row in result.mappings().all()]
    finally:
        session.close()


def fetch_all_api_endpoints() -> list[Dict[str, Any]]:
    session = get_session()
    try:
        result = session.execute(api_endpoint_table.select())
        return [dict(row) for row in result.mappings().all()]
    finally:
        session.close()


def fetch_all_dependencies() -> list[Dict[str, Any]]:
    session = get_session()
    try:
        result = session.execute(dependency_table.select())
        return [dict(row) for row in result.mappings().all()]
    finally:
        session.close()


def fetch_all_dependency_advisories() -> list[Dict[str, Any]]:
    session = get_session()
    try:
        result = session.execute(dependency_advisory_table.select())
        return [dict(row) for row in result.mappings().all()]
    finally:
        session.close()
