import datetime
import json
from pathlib import Path
from typing import Any, Dict, List

from verifier import is_confirmed_verification_status


HIGH_VALUE_FAMILIES = {
    "dom_xss",
    "command_injection",
    "code_injection",
    "sql_injection",
    "ssrf",
    "request_forgery",
    "unsafe_deserialization",
    "zip_slip",
}

NOT_ANALYZED_STATUSES = {
    "pre_ignored",
    "dedup_grouped",
}


def _normalize_status(value: Any) -> str:
    status = (value or "").strip().lower()
    if not status:
        return "ok"
    return status


def _inc(counter: Dict[str, int], value: Any) -> None:
    val = str(value or "").strip() or "unknown"
    counter[val] = counter.get(val, 0) + 1


def _sort_counter(counter: Dict[str, int]) -> Dict[str, int]:
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))


def _coerce_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except Exception:
        return None


def _confidence_bucket(value: Any) -> str:
    confidence = _coerce_int(value)
    if confidence is None:
        return "unknown"
    if confidence >= 80:
        return "high"
    if confidence >= 50:
        return "medium"
    return "low"


def _normalize_local_repro(value: Any) -> Dict[str, Any]:
    if isinstance(value, str):
        text = value.strip()
        if text[:1] in {"{", "["}:
            try:
                payload = json.loads(text)
            except Exception:
                payload = value
        else:
            payload = value
    else:
        payload = value

    if isinstance(payload, dict):
        execution_state = str(payload.get("execution_state", "") or "").strip().lower() or "planned"
        state_display = {
            "validated": "validated",
            "planned": "planned",
            "manual_review_needed": "manual_review_needed",
            "not_recommended": "not_recommended",
            "skipped": "skipped",
        }.get(execution_state, execution_state)
        return {
            "payload": payload,
            "display": state_display or "unknown",
            "execution_state": execution_state,
            "execution_state_display": state_display or "unknown",
            "kind_display": str(payload.get("plan_id") or payload.get("family") or "structured").strip() or "structured",
            "is_structured": True,
        }
    if isinstance(value, bool):
        display = "yes" if value else "no"
        return {
            "payload": value,
            "display": display,
            "execution_state": display,
            "execution_state_display": display,
            "kind_display": "legacy",
            "is_structured": False,
        }
    text = str(value or "").strip().lower()
    if not text:
        text = "unknown"
    mapping = {
        "true": "yes",
        "false": "no",
        "1": "yes",
        "0": "no",
        "y": "yes",
        "n": "no",
    }
    display = mapping.get(text, text)
    return {
        "payload": value,
        "display": display,
        "execution_state": display,
        "execution_state_display": display,
        "kind_display": "legacy",
        "is_structured": False,
    }


def _json_default(value: Any):
    if isinstance(value, Path):
        return str(value)
    raise TypeError(f"Object of type {value.__class__.__name__} is not JSON serializable")


def _first_present(*values: Any) -> Any:
    for value in values:
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        return value
    return None


def _normalize_verification_status(value: Any) -> str:
    status = str(value or "").strip().lower()
    aliases = {
        "verified": "structurally_verified",
        "needs_review": "needs_manual_review",
    }
    return aliases.get(status, status or "unknown")


def _is_confirmed_finding(finding: Dict[str, Any], verification_status: str) -> bool:
    if verification_status:
        return is_confirmed_verification_status(verification_status)
    return bool(finding.get("exploitable", False))


def generate_metrics(
    output_path: Path,
    project_name: str,
    findings: List[Dict[str, Any]],
    scan_profile: Dict[str, Any] | None = None,
    query_plan: Dict[str, Any] | None = None,
) -> None:
    raw_total = 0
    ok_total = 0
    failed_total = 0
    confirmed_total = 0
    review_only_total = 0
    pre_ignored_total = 0
    analysis_failed_total = 0
    dedup_grouped_count = 0
    high_value_ok_total = 0
    high_value_confirmed_total = 0
    dedup_total = 0

    by_status: Dict[str, int] = {}
    by_severity_ok: Dict[str, int] = {}
    by_family_ok: Dict[str, int] = {}
    by_rule_ok: Dict[str, int] = {}
    confirmed_by_severity: Dict[str, int] = {}
    confirmed_by_family: Dict[str, int] = {}
    confirmed_by_rule: Dict[str, int] = {}
    review_by_severity: Dict[str, int] = {}
    review_by_family: Dict[str, int] = {}
    review_by_rule: Dict[str, int] = {}
    high_ok_by_severity: Dict[str, int] = {}
    high_ok_by_family: Dict[str, int] = {}
    high_ok_by_rule: Dict[str, int] = {}
    high_confirmed_by_severity: Dict[str, int] = {}
    high_confirmed_by_family: Dict[str, int] = {}
    high_confirmed_by_rule: Dict[str, int] = {}
    pre_ignored_by_rule: Dict[str, int] = {}
    pre_ignored_by_family: Dict[str, int] = {}
    pre_ignored_by_reason: Dict[str, int] = {}
    dedup_by_rule: Dict[str, int] = {}
    dedup_by_family: Dict[str, int] = {}
    failed_by_status: Dict[str, int] = {}
    failed_by_rule: Dict[str, int] = {}
    failed_by_family: Dict[str, int] = {}
    by_path_category: Dict[str, int] = {}
    by_boundary_decision: Dict[str, int] = {}
    by_boundary_reason: Dict[str, int] = {}
    verification_status_counts: Dict[str, int] = {}
    verification_method_counts: Dict[str, int] = {}
    verification_local_repro_counts: Dict[str, int] = {}
    verification_confidence_bucket_counts: Dict[str, int] = {}
    verification_status_breakdown: Dict[str, Dict[str, Dict[str, int] | int]] = {}
    verification_with_summary_count = 0
    verification_with_evidence_count = 0
    verification_with_verified_at_count = 0
    verification_with_structured_local_repro_count = 0

    for finding in findings:
        status = _normalize_status(finding.get("analysis_status"))
        _inc(by_path_category, finding.get("path_category"))
        _inc(by_boundary_decision, finding.get("boundary_decision"))
        if finding.get("boundary_reason"):
            _inc(by_boundary_reason, finding.get("boundary_reason"))
        if status == "dedup_grouped":
            dedup_grouped_count += 1
            _inc(dedup_by_rule, finding.get("rule_id"))
            _inc(dedup_by_family, finding.get("issue_family"))
            try:
                dedup_total += int(finding.get("dedup_count", 0) or 0)
            except Exception:
                pass
            continue

        raw_total += 1
        _inc(by_status, status)

        if status == "pre_ignored":
            pre_ignored_total += 1
            _inc(pre_ignored_by_rule, finding.get("rule_id"))
            _inc(pre_ignored_by_family, finding.get("issue_family"))
            _inc(pre_ignored_by_reason, finding.get("pre_ai_ignored_reason"))
            continue

        if status != "ok":
            failed_total += 1
            analysis_failed_total += 1
            _inc(failed_by_status, status)
            _inc(failed_by_rule, finding.get("rule_id"))
            _inc(failed_by_family, finding.get("issue_family"))
            continue

        ok_total += 1
        _inc(by_severity_ok, finding.get("severity"))
        _inc(by_family_ok, finding.get("issue_family"))
        _inc(by_rule_ok, finding.get("rule_id"))

        verification_status = _normalize_verification_status(finding.get("verification_status"))
        verification_method = str(
            _first_present(
                finding.get("verification_method"),
                finding.get("method"),
            )
            or ""
        ).strip() or "unknown"
        verification_confidence = _coerce_int(
            _first_present(
                finding.get("verification_confidence"),
                finding.get("confidence"),
                finding.get("confidence_score"),
            )
        )
        verification_confidence_bucket = _confidence_bucket(verification_confidence)
        local_repro_info = _normalize_local_repro(finding.get("local_repro"))
        verification_summary = str(
            _first_present(
                finding.get("verification_summary"),
                finding.get("summary"),
                finding.get("reasoning_chain"),
            )
            or ""
        ).strip()
        verification_evidence = _first_present(
            finding.get("verification_evidence"),
            finding.get("evidence"),
        )
        verified_at = str(finding.get("verified_at") or "").strip()

        _inc(verification_status_counts, verification_status)
        _inc(verification_method_counts, verification_method)
        _inc(verification_local_repro_counts, local_repro_info["execution_state_display"])
        _inc(verification_confidence_bucket_counts, verification_confidence_bucket)
        if verification_summary:
            verification_with_summary_count += 1
        if verification_evidence not in (None, "", [], {}):
            verification_with_evidence_count += 1
        if verified_at:
            verification_with_verified_at_count += 1
        if local_repro_info["is_structured"]:
            verification_with_structured_local_repro_count += 1

        breakdown = verification_status_breakdown.setdefault(
            verification_status,
            {
                "total": 0,
                "by_severity": {},
                "by_family": {},
                "by_rule": {},
                "by_method": {},
                "by_local_repro": {},
            },
        )
        breakdown["total"] += 1
        _inc(breakdown["by_severity"], finding.get("severity"))
        _inc(breakdown["by_family"], finding.get("issue_family"))
        _inc(breakdown["by_rule"], finding.get("rule_id"))
        _inc(breakdown["by_method"], verification_method)
        _inc(breakdown["by_local_repro"], local_repro_info["execution_state_display"])

        issue_family = str(finding.get("issue_family", "") or "")
        is_high_value = issue_family in HIGH_VALUE_FAMILIES
        is_confirmed = _is_confirmed_finding(finding, verification_status)

        if is_confirmed:
            confirmed_total += 1
            _inc(confirmed_by_severity, finding.get("severity"))
            _inc(confirmed_by_family, finding.get("issue_family"))
            _inc(confirmed_by_rule, finding.get("rule_id"))
            if is_high_value:
                high_value_confirmed_total += 1
                _inc(high_confirmed_by_severity, finding.get("severity"))
                _inc(high_confirmed_by_family, finding.get("issue_family"))
                _inc(high_confirmed_by_rule, finding.get("rule_id"))
        else:
            review_only_total += 1
            _inc(review_by_severity, finding.get("severity"))
            _inc(review_by_family, finding.get("issue_family"))
            _inc(review_by_rule, finding.get("rule_id"))

        if is_high_value:
            high_value_ok_total += 1
            _inc(high_ok_by_severity, finding.get("severity"))
            _inc(high_ok_by_family, finding.get("issue_family"))
            _inc(high_ok_by_rule, finding.get("rule_id"))

    payload = {
        "project": project_name,
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan_profile": scan_profile or {},
        "query_plan": query_plan or {},
        "totals": {
            "all": raw_total,
            "ok": ok_total,
            "failed": failed_total,
        },
        "totals_detail": {
            "analyzed": max(raw_total - pre_ignored_total, 0),
            "confirmed": confirmed_total,
            "review_only": review_only_total,
            "pre_ignored": pre_ignored_total,
            "analysis_failed": analysis_failed_total,
            "dedup_grouped_records": dedup_grouped_count,
            "dedup_grouped_total": dedup_total,
        },
        "by_status": _sort_counter(by_status),
        "by_path_category": _sort_counter(by_path_category),
        "by_boundary_decision": _sort_counter(by_boundary_decision),
        "by_boundary_reason": _sort_counter(by_boundary_reason),
        "by_severity_ok": _sort_counter(by_severity_ok),
        "by_family_ok": _sort_counter(by_family_ok),
        "by_rule_ok": _sort_counter(by_rule_ok),
        "confirmed_vulnerabilities": {
            "total": confirmed_total,
            "by_severity": _sort_counter(confirmed_by_severity),
            "by_family": _sort_counter(confirmed_by_family),
            "by_rule": _sort_counter(confirmed_by_rule),
        },
        "review_only": {
            "total": review_only_total,
            "by_severity": _sort_counter(review_by_severity),
            "by_family": _sort_counter(review_by_family),
            "by_rule": _sort_counter(review_by_rule),
        },
        "high_value_ok": {
            "total": high_value_ok_total,
            "by_severity": _sort_counter(high_ok_by_severity),
            "by_family": _sort_counter(high_ok_by_family),
            "by_rule": _sort_counter(high_ok_by_rule),
        },
        "high_value_confirmed": {
            "total": high_value_confirmed_total,
            "by_severity": _sort_counter(high_confirmed_by_severity),
            "by_family": _sort_counter(high_confirmed_by_family),
            "by_rule": _sort_counter(high_confirmed_by_rule),
        },
        "not_analyzed": {
            "pre_ignored": {
                "total": pre_ignored_total,
                "by_rule": _sort_counter(pre_ignored_by_rule),
                "by_family": _sort_counter(pre_ignored_by_family),
                "by_reason": _sort_counter(pre_ignored_by_reason),
            }
        },
        "dedup_grouped": {
            "records": dedup_grouped_count,
            "grouped_total": dedup_total,
            "by_rule": _sort_counter(dedup_by_rule),
            "by_family": _sort_counter(dedup_by_family),
        },
        "failed": {
            "by_status": _sort_counter(failed_by_status),
            "by_rule": _sort_counter(failed_by_rule),
            "by_family": _sort_counter(failed_by_family),
        },
        "client_verification": {
            "total": ok_total,
            "with_summary": verification_with_summary_count,
            "with_evidence": verification_with_evidence_count,
            "with_verified_at": verification_with_verified_at_count,
            "with_structured_local_repro": verification_with_structured_local_repro_count,
            "by_status": _sort_counter(verification_status_counts),
            "by_method": _sort_counter(verification_method_counts),
            "by_local_repro": _sort_counter(verification_local_repro_counts),
            "by_confidence_bucket": _sort_counter(verification_confidence_bucket_counts),
            "status_breakdown": {
                key: {
                    "total": value["total"],
                    "by_severity": _sort_counter(value["by_severity"]),
                    "by_family": _sort_counter(value["by_family"]),
                    "by_rule": _sort_counter(value["by_rule"]),
                    "by_method": _sort_counter(value["by_method"]),
                    "by_local_repro": _sort_counter(value["by_local_repro"]),
                }
                for key, value in sorted(
                    verification_status_breakdown.items(),
                    key=lambda kv: (-int(kv[1]["total"]), kv[0]),
                )
            },
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=_json_default),
        encoding="utf-8",
    )
