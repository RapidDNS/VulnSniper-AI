# alerter.py
"""实时告警模块（Feishu Alerter）
提供 send_feishu_alert 函数，将高危漏洞以交互式卡片方式推送。
"""
import json
import os
import time
import threading
import requests
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict
from config import FEISHU_WEBHOOK_URL
from fact_pack import issue_label
from repro_note import extract_repro_fields, strip_transport_noise

_ALERT_THREADS: list[threading.Thread] = []
_ALERT_THREADS_LOCK = threading.Lock()
_LOG_LOCK = threading.Lock()
_ALERT_LOG_PATH: Path | None = None
_MAX_RETRIES = 3
_RETRY_DELAY_SECONDS = 1.5
_REQUEST_TIMEOUT_SECONDS = 5


def configure_feishu_alert_logging(log_path: str | Path) -> None:
    """配置飞书告警落盘文件路径。"""
    global _ALERT_LOG_PATH
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _ALERT_LOG_PATH = path


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log_alert_event(event: Dict[str, object]) -> None:
    if _ALERT_LOG_PATH is None:
        return
    record = {"timestamp": _iso_now(), **event}
    line = json.dumps(record, ensure_ascii=False)
    with _LOG_LOCK:
        with _ALERT_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def _clip(text: object, limit: int) -> str:
    value = str(text or "").replace("```", "`").strip()
    if len(value) > limit:
        return value[:limit].rstrip() + "\n...(已截断)"
    return value


def _build_card(vuln_data: Dict[str, any]) -> Dict:
    """构造 Feishu Interactive Card JSON。"""
    severity = vuln_data.get("severity", "Unknown")
    color = "red"
    if str(severity).lower() == "medium":
        color = "orange"
    elif str(severity).lower() == "critical":
        color = "purple"

    project = vuln_data.get("project_name", "")
    family = issue_label(
        {
            "rule_id": vuln_data.get("rule_id"),
            "fact_pack": vuln_data.get("fact_pack") or {},
        },
        vuln_data,
    )
    title = f"🚨 [FuzzEvolve] [{severity} 预警] {project} 发现 {family} 漏洞"
    fields = extract_repro_fields(
        {
            "project": project,
            "project_name": project,
            "file_path": vuln_data.get("file_path", ""),
            "relative_file_path": vuln_data.get("file_path", ""),
            "code_snippet": vuln_data.get("code_snippet") or "",
            "embed_urls": vuln_data.get("embed_urls") or [],
            "fact_pack": vuln_data.get("fact_pack") or {},
            "start_line": vuln_data.get("start_line"),
        },
        vuln_data,
    )
    file_path = fields["file_path"] or vuln_data.get("file_path", "")
    start_line = vuln_data.get("start_line") or ""
    end_line = vuln_data.get("end_line") or ""
    loc = f"{file_path}:{start_line}-{end_line}" if start_line else file_path
    snippet = _clip(fields.get("code_snippet") or vuln_data.get("code_snippet") or "", 700)
    reasoning = _clip(strip_transport_noise(vuln_data.get("reasoning_chain", "")), 800)
    poc = _clip(strip_transport_noise(vuln_data.get("poc") or ""), 1200)
    if not poc.startswith("【入口】") or "【访问】" not in poc:
        poc = _clip(
            "\n".join(
                [
                    f"【入口】{fields['entry_url']}",
                    f"【访问】{fields.get('demo_url') or fields.get('visit_url') or fields['entry_url']}",
                    f"【无害示例】{fields.get('demo_input') or ''}",
                    f"【输入】{fields['input_source']}",
                    f"【输出】{fields['output_sink']}",
                    f"【根因】{fields['root_cause']}",
                    f"【触发】{fields['trigger_path']}",
                    f"【说明】{poc}" if poc and not poc.startswith("【入口】") else "",
                ]
            ).strip(),
            1400,
        )

    elements = [
        {"tag": "div", "text": {"tag": "lark_md", "content": "FuzzEvolve 漏洞复核"}},
        {
            "tag": "div",
            "fields": [
                {"is_short": True, "text": {"tag": "lark_md", "content": f"**危险等级**:\n{severity}"}},
                {"is_short": True, "text": {"tag": "lark_md", "content": f"**置信度**:\n{vuln_data.get('confidence_score', 'N/A')}"}},
                {"is_short": True, "text": {"tag": "lark_md", "content": f"**验证状态**:\n{vuln_data.get('verification_status') or 'n/a'}"}},
                {"is_short": True, "text": {"tag": "lark_md", "content": f"**漏洞类型**:\n{family}"}},
            ],
        },
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**站点**: {fields['site_url'] or project}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**入口 URL**: {fields['entry_url'] or '-'}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**访问 URL**: {fields.get('demo_url') or fields.get('visit_url') or '-'}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**无害示例**: `{fields.get('demo_input') or '-'}`"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**输入**: {fields['input_source'] or '-'}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**输出**: {fields['output_sink'] or '-'}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**根因**: {fields['root_cause'] or '-'}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**如何触发**: {fields['trigger_path'] or '-'}"}},
        {"tag": "div", "text": {"tag": "lark_md", "content": f"**漏洞文件**: `{loc}`"}},
    ]
    if snippet:
        elements.extend(
            [
                {"tag": "hr"},
                {"tag": "div", "text": {"tag": "lark_md", "content": f"**命中代码**:\n```javascript\n{snippet}\n```"}},
            ]
        )
    elements.extend(
        [
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": f"**研判分析链**:\n{reasoning or '-' }"}},
            {"tag": "hr"},
            {"tag": "div", "text": {"tag": "lark_md", "content": f"**复现说明**:\n```text\n{poc or 'N/A'}\n```"}},
        ]
    )
    return {
        "config": {"wide_screen_mode": True},
        "header": {"title": {"tag": "plain_text", "content": title}, "template": color},
        "elements": elements,
    }


def _post_card(card: Dict, vuln_data: Dict[str, any]) -> None:
    """向 Feishu Webhook POST 卡片 JSON，失败时自动重试并落盘。"""
    headers = {"Content-Type": "application/json"}
    data = json.dumps({"msg_type": "interactive", "card": card})
    alert_context = {
        "project_name": str(vuln_data.get("project_name", "")),
        "vuln_type": str(vuln_data.get("vuln_type", "")),
        "severity": str(vuln_data.get("severity", "")),
        "file_path": str(vuln_data.get("file_path", "")),
    }
    # 强制不使用代理
    proxies = {
        "http": None,
        "https": None,
    }
    for attempt in range(1, _MAX_RETRIES + 1):
        _log_alert_event(
            {
                "event": "attempt",
                "attempt": attempt,
                **alert_context,
            }
        )
        try:
            resp = requests.post(
                FEISHU_WEBHOOK_URL,
                headers=headers,
                data=data,
                timeout=_REQUEST_TIMEOUT_SECONDS,
                proxies=proxies,
            )
            print(f"[Feishu Alerter] HTTP {resp.status_code}: {resp.text}")
            resp.raise_for_status()
            _log_alert_event(
                {
                    "event": "success",
                    "attempt": attempt,
                    "http_status": resp.status_code,
                    "response_text": resp.text[:500],
                    **alert_context,
                }
            )
            return
        except Exception as e:
            # 记录错误但不抛出，防止影响主流程
            print(f"[Feishu Alerter] 第 {attempt}/{_MAX_RETRIES} 次发送失败: {e}")
            _log_alert_event(
                {
                    "event": "failure",
                    "attempt": attempt,
                    "error": str(e),
                    **alert_context,
                }
            )
            if attempt < _MAX_RETRIES:
                time.sleep(_RETRY_DELAY_SECONDS * attempt)

    _log_alert_event(
        {
            "event": "give_up",
            "attempts": _MAX_RETRIES,
            **alert_context,
        }
    )


def send_feishu_alert(vuln_data: Dict[str, any]) -> None:
    """异步发送漏洞告警，并登记线程以便主流程退出前统一等待。"""
    if os.environ.get("VULNSNIPER_SKIP_FEISHU", "").strip().lower() in {"1", "true", "yes"}:
        _log_alert_event(
            {
                "event": "skipped",
                "reason": "benchmark_skip_feishu",
                "project_name": str(vuln_data.get("project_name", "")),
                "vuln_type": str(vuln_data.get("vuln_type", "")),
                "severity": str(vuln_data.get("severity", "")),
                "file_path": str(vuln_data.get("file_path", "")),
            }
        )
        return
    if not str(FEISHU_WEBHOOK_URL or "").strip():
        _log_alert_event(
            {
                "event": "skipped",
                "reason": "missing_webhook_url",
                "project_name": str(vuln_data.get("project_name", "")),
                "vuln_type": str(vuln_data.get("vuln_type", "")),
                "severity": str(vuln_data.get("severity", "")),
                "file_path": str(vuln_data.get("file_path", "")),
            }
        )
        return
    card = _build_card(vuln_data)
    _log_alert_event(
        {
            "event": "queued",
            "project_name": str(vuln_data.get("project_name", "")),
            "vuln_type": str(vuln_data.get("vuln_type", "")),
            "severity": str(vuln_data.get("severity", "")),
            "file_path": str(vuln_data.get("file_path", "")),
        }
    )
    thread = threading.Thread(target=_post_card, args=(card, vuln_data))
    with _ALERT_THREADS_LOCK:
        _ALERT_THREADS.append(thread)
    thread.start()


def wait_for_pending_feishu_alerts(timeout_per_thread: float | None = None) -> None:
    """在主流程退出前等待已启动的飞书发送线程完成。"""
    if timeout_per_thread is None:
        timeout_per_thread = (
            _REQUEST_TIMEOUT_SECONDS * _MAX_RETRIES
            + _RETRY_DELAY_SECONDS * sum(range(1, _MAX_RETRIES))
            + 2.0
        )
    with _ALERT_THREADS_LOCK:
        threads = list(_ALERT_THREADS)
        _ALERT_THREADS.clear()

    if not threads:
        return

    print(f"[Feishu Alerter] 等待 {len(threads)} 条告警发送完成...")
    for thread in threads:
        thread.join(timeout=timeout_per_thread)
        if thread.is_alive():
            print("[Feishu Alerter] 等待发送超时，线程仍未结束")
            _log_alert_event(
                {
                    "event": "join_timeout",
                    "timeout_per_thread": timeout_per_thread,
                }
            )
