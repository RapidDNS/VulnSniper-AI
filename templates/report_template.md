# {{ project_name }} 漏洞报告

*生成时间*: {{ date }}

## 结果概览

### 输入画像

- **输入类型**: {{ scan_profile.input_kind or "unknown" }}
- **输入等级**: {{ scan_profile.input_tier or "unknown" }}
- **完整性状态**: {{ scan_profile.recovery_status or "unknown" }}
- **完整性分数**: {{ scan_profile.recovery_score or 0 }}
- **推荐扫描模式**: {{ scan_profile.recommended_scan_mode or "unknown" }}
- **推荐查询画像**: {{ scan_profile.query_profile_recommendation or "unknown" }}
- **JS/TS 类文件数**: {{ scan_profile.js_like_files or 0 }}
- **压缩文件数**: {{ scan_profile.minified_files or 0 }}
- **第三方文件数**: {{ scan_profile.third_party_files or 0 }}
- **生成产物文件数**: {{ scan_profile.generated_files or 0 }}
- **unresolved import 数**: {{ scan_profile.unresolved_import_count or 0 }}
{% if scan_profile.missing_dependency_signals %}
- **缺失信号**: {{ scan_profile.missing_dependency_signals | join("；") }}
{% endif %}
{% if scan_profile.notes %}
- **输入限制**: {{ scan_profile.notes | join("；") }}
{% endif %}
{% if scan_profile.evidence_requirements %}
- **证据要求（按输入等级默认）**: {{ scan_profile.evidence_requirements | join("；") }}
{% endif %}
{% if scan_profile.default_risk_explanation %}
- **默认解释文案**: {{ scan_profile.default_risk_explanation }}
{% endif %}

{% if path_category_counts %}
### 路径边界分布

| 类别 | 数量 |
| ---- | ---- |
{% for category, count in path_category_counts.items() %}
| {{ category }} | {{ count }} |
{% endfor %}
{% endif %}

{% if query_plan %}
### 查询选择计划

| 模式 | manifest | recommendation | reason | profile |
| ---- | -------- | -------------- | ------ | ------- |
{% for mode, plan in query_plan.items() %}
| {{ mode }} | {{ plan.manifest_path }} | {{ plan.recommendation }} | {{ plan.selection_reason }} | {{ "enabled" if plan.respect_profile else "disabled" }} |
{% endfor %}
{% endif %}

{% if verification_overview.total %}
### 客户端验证分布

- **纳入统计**: {{ verification_overview.total }} 条已完成 AI 研判的记录
- **带验证摘要**: {{ verification_overview.with_summary }}
- **带验证证据**: {{ verification_overview.with_evidence }}
- **带验证时间**: {{ verification_overview.with_verified_at }}
- **结构化本地验证方案**: {{ verification_overview.with_structured_local_repro }}

{% if verification_status_counts %}
#### 验证状态分布

| 验证状态 | 数量 |
| -------- | ---- |
{% for key, count in verification_status_counts.items() %}
| {{ key }} | {{ count }} |
{% endfor %}
{% endif %}

{% if verification_method_counts %}
#### 验证方式分布

| 验证方式 | 数量 |
| -------- | ---- |
{% for key, count in verification_method_counts.items() %}
| {{ key }} | {{ count }} |
{% endfor %}
{% endif %}

{% if verification_local_repro_counts %}
#### 本地复现分布

| 本地复现 | 数量 |
| -------- | ---- |
{% for key, count in verification_local_repro_counts.items() %}
| {{ key }} | {{ count }} |
{% endfor %}
{% endif %}

{% if verification_confidence_bucket_counts %}
#### 验证置信度分布

| 置信度分桶 | 数量 |
| ---------- | ---- |
{% for key, count in verification_confidence_bucket_counts.items() %}
| {{ key }} | {{ count }} |
{% endfor %}
{% endif %}
{% endif %}

{% if api_inventory_summary or dependency_inventory_summary %}
### 附加情报输出

{% if api_inventory_summary %}
- **API 资产**: 已生成，接口数 {{ api_inventory_summary.endpoint_count }}，扫描文件数 {{ api_inventory_summary.scanned_files }}
- **API JSON**: `{{ api_inventory_summary.json_path }}`
- **API Markdown**: `{{ api_inventory_summary.markdown_path }}`
{% if api_inventory_summary.templates_json_path %}
- **API 请求模板**: 已生成，模板数 {{ api_inventory_summary.templates_count }}
- **Templates JSON**: `{{ api_inventory_summary.templates_json_path }}`
- **Templates Markdown**: `{{ api_inventory_summary.templates_markdown_path }}`
{% endif %}
{% if api_inventory_summary.test_input_json_path %}
- **外部测试输入(JSON)**: `{{ api_inventory_summary.test_input_json_path }}`
{% endif %}
{% endif %}

{% if dependency_inventory_summary %}
- **依赖情报**: 已生成，依赖数 {{ dependency_inventory_summary.dependency_count }}，package.json 文件数 {{ dependency_inventory_summary.package_json_files }}，lockfile 数 {{ dependency_inventory_summary.lockfile_count }}
- **依赖 JSON**: `{{ dependency_inventory_summary.json_path }}`
- **依赖 Markdown**: `{{ dependency_inventory_summary.markdown_path }}`
{% if dependency_inventory_summary.advisory_json_path %}
- **advisory 匹配**: 已生成，数据源加载={{ dependency_inventory_summary.advisory_loaded }}，匹配数 {{ dependency_inventory_summary.advisory_match_count }}
- **advisory JSON**: `{{ dependency_inventory_summary.advisory_json_path }}`
- **advisory Markdown**: `{{ dependency_inventory_summary.advisory_markdown_path }}`
{% if dependency_inventory_summary.advisory_reason %}
- **advisory 状态**: {{ dependency_inventory_summary.advisory_reason }}
{% endif %}
{% endif %}
{% if dependency_inventory_summary.osv_json_path %}
- **OSV 匹配**: 已生成，请求数 {{ dependency_inventory_summary.osv_query_count }}，匹配数 {{ dependency_inventory_summary.osv_match_count }}
- **OSV JSON**: `{{ dependency_inventory_summary.osv_json_path }}`
- **OSV Markdown**: `{{ dependency_inventory_summary.osv_markdown_path }}`
{% if dependency_inventory_summary.osv_reason %}
- **OSV 状态**: {{ dependency_inventory_summary.osv_reason }}
{% endif %}
{% endif %}
{% endif %}

- **边界说明**: 上述情报文档是附加分析产物，不等同于已确认漏洞或完整服务端契约。
{% endif %}

### 已确认可利用漏洞

| 序号 | 类型 | 严重程度 | 文件路径 | 验证状态 | 验证方式 | 置信度 | 本地复现 |
| ---- | ---- | -------- | -------- | -------- | -------- | ------ | -------- |
{% for f in confirmed_primary_findings %}
| {{ loop.index }} | {{ f.vuln_type }} | {{ f.severity }} | {{ f.file_path }} | {{ f.verification_status_display or f.verification_status or "unknown" }} | {{ f.verification_method_display or f.verification_method or f.method or "unknown" }} | {{ f.verification_confidence_display if f.verification_confidence_display not in ("", none, "-") else (f.verification_confidence or f.confidence or f.confidence_score or "-") }} | {{ f.local_repro_display }} |
{% endfor %}

{% if review_only_primary_findings %}
### 已分析但当前不可利用/待复核

| 序号 | 类型 | 严重程度 | 文件路径 | 验证状态 | 验证方式 | 置信度 | 本地复现 |
| ---- | ---- | -------- | -------- | -------- | -------- | ------ | -------- |
{% for f in review_only_primary_findings %}
| {{ loop.index }} | {{ f.vuln_type }} | {{ f.severity }} | {{ f.file_path }} | {{ f.verification_status_display or f.verification_status or "unknown" }} | {{ f.verification_method_display or f.verification_method or f.method or "unknown" }} | {{ f.verification_confidence_display if f.verification_confidence_display not in ("", none, "-") else (f.verification_confidence or f.confidence or f.confidence_score or "-") }} | {{ f.local_repro_display }} |
{% endfor %}
{% endif %}

{% if confirmed_secret_findings or review_only_secret_findings %}
### hardcoded secret（单独展示）

| 序号 | 类型 | 严重程度 | 文件路径 | 验证状态 | 验证方式 | 置信度 | 本地复现 |
| ---- | ---- | -------- | -------- | -------- | -------- | ------ | -------- |
{% for f in confirmed_secret_findings + review_only_secret_findings %}
| {{ loop.index }} | {{ f.vuln_type }} | {{ f.severity }} | {{ f.file_path }} | {{ f.verification_status_display or f.verification_status or "unknown" }} | {{ f.verification_method_display or f.verification_method or f.method or "unknown" }} | {{ f.verification_confidence_display if f.verification_confidence_display not in ("", none, "-") else (f.verification_confidence or f.confidence or f.confidence_score or "-") }} | {{ f.local_repro_display }} |
{% endfor %}
{% endif %}

{% if failed_findings %}
### 研判失败/降级（需关注漏判风险）

| 序号 | 状态 | 类型 | 严重程度 | 文件路径 |
| ---- | ---- | ---- | -------- | -------- |
{% for f in failed_findings %}
| {{ loop.index }} | {{ f.analysis_status }} | {{ f.vuln_type }} | {{ f.severity }} | {{ f.file_path }} |
{% endfor %}
{% endif %}

{% if pre_ignored_findings %}
### 预过滤结果（未进入 AI 研判）

| 序号 | 原因 | 规则 | 文件路径 |
| ---- | ---- | ---- | -------- |
{% for f in pre_ignored_findings %}
| {{ loop.index }} | {{ f.pre_ai_ignored_reason }} | {{ f.vuln_type }} | {{ f.file_path }} |
{% endfor %}
{% endif %}

{% if dedup_grouped_findings %}
### 去重聚合结果（代表样本）

| 序号 | 组键 | 数量 | 规则 | 文件路径 |
| ---- | ---- | ---- | ---- | -------- |
{% for f in dedup_grouped_findings %}
| {{ loop.index }} | {{ f.dedup_group_key }} | {{ f.dedup_count }} | {{ f.vuln_type }} | {{ f.file_path }} |
{% endfor %}
{% endif %}

---

## 详细信息
### 供应链风险情报
{% if dependency_advisories %}
- **说明**: 本章为依赖已知漏洞匹配情报，不等同于已确认可利用漏洞；若版本不完整或输入为降级模式，应以“候选线索”使用。

| 序号 | Package | Version | Advisory | Source | Severity | Match Confidence |
| ---- | ------- | ------- | -------- | ------ | -------- | ---------------- |
{% for item in dependency_advisories[:50] %}
| {{ loop.index }} | {{ item.package_name }} | {{ item.package_version or "-" }} | {{ item.advisory_id or "-" }} | {{ item.advisory_source or "-" }} | {{ item.severity or "-" }} | {{ item.match_confidence or "-" }} |
{% endfor %}
{% else %}
- 当前未生成供应链匹配结果，或未启用外部数据源/本地 advisory 数据源。
{% endif %}

### API 资产清单
{% if api_endpoints %}
- **说明**: 本章为前端源码中观察到的接口调用模式，不等同于服务端真实契约，不可直接推导“存在未授权/越权”。

| 序号 | Method | URL | Resolution | Auth Signals | Query Params | Body Fields | Response Signals | Test Hints |
| ---- | ------ | --- | ---------- | ------------ | ---------- | ----------- | --------------- | --------- |
{% for item in api_endpoints[:50] %}
| {{ loop.index }} | {{ item.method }} | {{ item.url }} | {{ item.resolution or "-" }} | {{ (item.auth_signals or []) | join(", ") or "-" }} | {{ (item.query_params or []) | join(", ") or "-" }} | {{ (item.body_fields or []) | join(", ") or "-" }} | {{ (item.response_field_signals or []) | join(", ") or "-" }} | {% set hints = [] %}{% for k,v in (item.test_hints or {}).items() %}{% if v.recommended %}{% set _ = hints.append(k) %}{% endif %}{% endfor %}{{ hints | join(", ") or "-" }} |
{% endfor %}
{% else %}
- 当前未生成 API 资产条目。
{% endif %}

### 已确认可利用漏洞
{% for f in confirmed_primary_findings %}
### 漏洞 {{ loop.index }} - {{ f.vuln_type }}
- **文件**: `{{ f.file_path }}`
- **严重程度**: {{ f.severity }}
- **可利用性**: {{ "是" if f.exploitable else "否" }}
- **客户端验证**: {{ f.verification_status_display or f.verification_status or "unknown" }} / {{ f.verification_method_display or f.verification_method or f.method or "unknown" }}
- **验证置信度**: {{ f.verification_confidence_display if f.verification_confidence_display not in ("", none, "-") else (f.verification_confidence or f.confidence or f.confidence_score or "-") }}
- **本地复现**: {{ f.local_repro_display }}
- **本地验证方案**: {{ f.local_repro_kind_display }}
- **验证时间**: {{ f.verified_at_display }}
- **验证摘要**: {{ f.verification_summary_display if f.verification_summary_display not in ("", none, "-") else (f.verification_summary or f.summary or f.reasoning_chain or "-") }}
- **漏洞类型**: {{ f.vuln_type }}
- **规则安全分**: {{ f.rule_security_severity }}
- **产物身份**: {{ f.artifact_kind or "-" }} / {{ f.lib_fingerprint or "-" }} / cluster={{ f.cluster_count or 1 }}
- **资格**: {{ f.report_class or "-" }} / sink_arg={{ f.sink_arg_kind or "-" }} / principal={{ f.source_principal or "-" }}
- **规则精度**: {{ f.rule_precision }}
- **家族**: {{ f.vuln_type }}
- **路径类别**: {{ f.path_category }}
- **边界处理**: {{ f.boundary_decision }} / {{ f.boundary_reason }}
- **验证证据**:
{% if f.verification_evidence_list %}
{% for item in f.verification_evidence_list %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证观察信号**:
{% if f.local_repro_observed_signals %}
{% for item in f.local_repro_observed_signals %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证成功判定**:
{% if f.local_repro_success_criteria %}
{% for item in f.local_repro_success_criteria %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地最小化验证步骤**:
{% if f.local_repro_steps %}
{% for item in f.local_repro_steps %}
  - Step {{ item.step }}: {{ item.action }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **分析链**:
```
{{ f.reasoning_chain }}
```
- **PoC**:
```javascript
{{ f.poc }}
```
---
{% endfor %}

{% if review_only_primary_findings %}
### 已分析但当前不可利用/待复核
{% for f in review_only_primary_findings %}
### 记录 {{ loop.index }} - {{ f.vuln_type }}
- **文件**: `{{ f.file_path }}`
- **严重程度**: {{ f.severity }}
- **可利用性**: {{ "是" if f.exploitable else "否" }}
- **客户端验证**: {{ f.verification_status_display or f.verification_status or "unknown" }} / {{ f.verification_method_display or f.verification_method or f.method or "unknown" }}
- **验证置信度**: {{ f.verification_confidence_display if f.verification_confidence_display not in ("", none, "-") else (f.verification_confidence or f.confidence or f.confidence_score or "-") }}
- **本地复现**: {{ f.local_repro_display }}
- **本地验证方案**: {{ f.local_repro_kind_display }}
- **验证时间**: {{ f.verified_at_display }}
- **验证摘要**: {{ f.verification_summary_display if f.verification_summary_display not in ("", none, "-") else (f.verification_summary or f.summary or f.reasoning_chain or "-") }}
- **漏洞类型**: {{ f.vuln_type }}
- **规则安全分**: {{ f.rule_security_severity }}
- **产物身份**: {{ f.artifact_kind or "-" }} / {{ f.lib_fingerprint or "-" }} / cluster={{ f.cluster_count or 1 }}
- **资格**: {{ f.report_class or "-" }} / sink_arg={{ f.sink_arg_kind or "-" }} / principal={{ f.source_principal or "-" }}
- **规则精度**: {{ f.rule_precision }}
- **家族**: {{ f.vuln_type }}
- **路径类别**: {{ f.path_category }}
- **边界处理**: {{ f.boundary_decision }} / {{ f.boundary_reason }}
- **验证证据**:
{% if f.verification_evidence_list %}
{% for item in f.verification_evidence_list %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证观察信号**:
{% if f.local_repro_observed_signals %}
{% for item in f.local_repro_observed_signals %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证成功判定**:
{% if f.local_repro_success_criteria %}
{% for item in f.local_repro_success_criteria %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地最小化验证步骤**:
{% if f.local_repro_steps %}
{% for item in f.local_repro_steps %}
  - Step {{ item.step }}: {{ item.action }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **分析链**:
```
{{ f.reasoning_chain }}
```
- **PoC**:
```javascript
{{ f.poc }}
```
---
{% endfor %}
{% endif %}

{% if confirmed_secret_findings or review_only_secret_findings %}
### hardcoded secret（低信号项）
{% for f in confirmed_secret_findings + review_only_secret_findings %}
### 低信号项 {{ loop.index }} - {{ f.vuln_type }}
- **文件**: `{{ f.file_path }}`
- **严重程度**: {{ f.severity }}
- **可利用性**: {{ "是" if f.exploitable else "否" }}
- **客户端验证**: {{ f.verification_status_display or f.verification_status or "unknown" }} / {{ f.verification_method_display or f.verification_method or f.method or "unknown" }}
- **验证置信度**: {{ f.verification_confidence_display if f.verification_confidence_display not in ("", none, "-") else (f.verification_confidence or f.confidence or f.confidence_score or "-") }}
- **本地复现**: {{ f.local_repro_display }}
- **本地验证方案**: {{ f.local_repro_kind_display }}
- **验证时间**: {{ f.verified_at_display }}
- **验证摘要**: {{ f.verification_summary_display if f.verification_summary_display not in ("", none, "-") else (f.verification_summary or f.summary or f.reasoning_chain or "-") }}
- **漏洞类型**: {{ f.vuln_type }}
- **规则安全分**: {{ f.rule_security_severity }}
- **产物身份**: {{ f.artifact_kind or "-" }} / {{ f.lib_fingerprint or "-" }} / cluster={{ f.cluster_count or 1 }}
- **资格**: {{ f.report_class or "-" }} / sink_arg={{ f.sink_arg_kind or "-" }} / principal={{ f.source_principal or "-" }}
- **规则精度**: {{ f.rule_precision }}
- **家族**: {{ f.vuln_type }}
- **路径类别**: {{ f.path_category }}
- **边界处理**: {{ f.boundary_decision }} / {{ f.boundary_reason }}
- **验证证据**:
{% if f.verification_evidence_list %}
{% for item in f.verification_evidence_list %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证观察信号**:
{% if f.local_repro_observed_signals %}
{% for item in f.local_repro_observed_signals %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证成功判定**:
{% if f.local_repro_success_criteria %}
{% for item in f.local_repro_success_criteria %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地最小化验证步骤**:
{% if f.local_repro_steps %}
{% for item in f.local_repro_steps %}
  - Step {{ item.step }}: {{ item.action }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **分析链**:
```
{{ f.reasoning_chain }}
```
- **PoC**:
```javascript
{{ f.poc }}
```
---
{% endfor %}
{% endif %}

{% if failed_findings %}
### 研判失败/降级（需关注漏判风险）
{% for f in failed_findings %}
### 记录 {{ loop.index }} - {{ f.vuln_type }}
- **状态**: {{ f.analysis_status }}
- **文件**: `{{ f.file_path }}`
- **严重程度**: {{ f.severity }}
- **客户端验证**: {{ f.verification_status_display or f.verification_status or "unknown" }} / {{ f.verification_method_display or f.verification_method or f.method or "unknown" }}
- **验证置信度**: {{ f.verification_confidence_display if f.verification_confidence_display not in ("", none, "-") else (f.verification_confidence or f.confidence or f.confidence_score or "-") }}
- **本地复现**: {{ f.local_repro_display }}
- **本地验证方案**: {{ f.local_repro_kind_display }}
- **验证时间**: {{ f.verified_at_display }}
- **验证摘要**: {{ f.verification_summary_display if f.verification_summary_display not in ("", none, "-") else (f.verification_summary or f.summary or f.reasoning_chain or "-") }}
- **漏洞类型**: {{ f.vuln_type }}
- **规则安全分**: {{ f.rule_security_severity }}
- **产物身份**: {{ f.artifact_kind or "-" }} / {{ f.lib_fingerprint or "-" }} / cluster={{ f.cluster_count or 1 }}
- **资格**: {{ f.report_class or "-" }} / sink_arg={{ f.sink_arg_kind or "-" }} / principal={{ f.source_principal or "-" }}
- **规则精度**: {{ f.rule_precision }}
- **家族**: {{ f.vuln_type }}
- **路径类别**: {{ f.path_category }}
- **边界处理**: {{ f.boundary_decision }} / {{ f.boundary_reason }}
- **验证证据**:
{% if f.verification_evidence_list %}
{% for item in f.verification_evidence_list %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证观察信号**:
{% if f.local_repro_observed_signals %}
{% for item in f.local_repro_observed_signals %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地验证成功判定**:
{% if f.local_repro_success_criteria %}
{% for item in f.local_repro_success_criteria %}
  - {{ item }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **本地最小化验证步骤**:
{% if f.local_repro_steps %}
{% for item in f.local_repro_steps %}
  - Step {{ item.step }}: {{ item.action }}
{% endfor %}
{% else %}
  - -
{% endif %}
- **原因/分析链**:
```
{{ f.reasoning_chain }}
```
---
{% endfor %}
{% endif %}

{% if pre_ignored_findings %}
### 预过滤结果（未进入 AI 研判）
{% for f in pre_ignored_findings %}
### 记录 {{ loop.index }} - {{ f.vuln_type }}
- **原因**: {{ f.pre_ai_ignored_reason }}
- **文件**: `{{ f.file_path }}`
- **漏洞类型**: {{ f.vuln_type }}
- **家族**: {{ f.vuln_type }}
- **路径类别**: {{ f.path_category }}
- **边界处理**: {{ f.boundary_decision }} / {{ f.boundary_reason }}
---
{% endfor %}
{% endif %}

{% if dedup_grouped_findings %}
### 去重聚合结果（代表样本）
{% for f in dedup_grouped_findings %}
### 记录 {{ loop.index }} - {{ f.vuln_type }}
- **组键**: {{ f.dedup_group_key }}
- **数量**: {{ f.dedup_count }}
- **文件**: `{{ f.file_path }}`
- **漏洞类型**: {{ f.vuln_type }}
- **家族**: {{ f.vuln_type }}
- **路径类别**: {{ f.path_category }}
- **边界处理**: {{ f.boundary_decision }} / {{ f.boundary_reason }}
---
{% endfor %}
{% endif %}
