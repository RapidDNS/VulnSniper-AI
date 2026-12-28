# 实施任务清单（Spec 驱动）

## 0. 基线与盘点
- [x] 列出当前“支持规则集合”：解析 `selected_queries_client.txt`/`selected_queries_server.txt` 得到所有启用 `.ql` 路径与其 `@id`/`ruleId`（以 SARIF `ruleId` 为准）
- [ ] 定义漏洞家族 taxonomy（基于 rule_id/keywords），并与现有 `infer_issue_family` 对齐或替换为更稳定的映射
- [x] 为前端类型建立覆盖矩阵：DOM XSS / Stored XSS / Reflected XSS / postMessage / Unsafe HTML Construction 是否已有规则、是否在 benchmark 上可验证

## 1. 数据结构与可观测性
- [x] 扩展数据库 schema：
  - 新增字段：`analysis_status`（ok/timeout/tool_error/format_error/evidence_insufficient/pre_ignored/dedup_grouped）
  - 新增字段：`rule_id`、`rule_security_severity`、`rule_precision`、`rule_level`
  - 新增字段：`issue_family`、`pre_ai_ignored_reason`、`dedup_group_key`
- [x] 统一“系统性失败”的写入策略：任何超时/工具失败/格式失败/证据不足都写入对应 `analysis_status`，而不是只写 Low 文案

## 2. 工具层增强（通用）
- [ ] `read_source_code`：流式读取 + 最大行数截断 + 参数校验
- [ ] `search_code_text`：新增文本搜索（默认）+ 预算 + 截断标识
- [ ] `search_code_regex`：限制 regex 长度 + 扫描预算（max_files/max_seconds）+ 截断标识
- [ ] `list_directory_files`：预算 + 截断标识 + 输出上限
- [x] 工具访问边界：限制在 `source_root` 内（resolve 后验证），避免越界读取

## 3. 协议层增强（通用）
- [x] Action 解析：只接受严格 `Action:` 行，避免误触发
- [x] JSON 提取：支持 ```json 代码块与混杂文本中提取 JSON 对象
- [ ] Tool args：支持 dict 形式参数，减少格式错误
- [ ] executed_actions 去重：对 action 内容做规范化（路径 normalize、空白 normalize），降低重复调用浪费预算

## 4. 利用 CodeQL 元信息（通用）
- [x] SARIF rule 表解析：把 name/precision/level/security-severity 附加进 finding
- [x] AI prompt 注入这些字段，用于更一致的判断与收敛（不替代取证门禁）
- [ ] 研判策略：对高 security-severity + 高 precision 的结果提升取证优先级

## 5. Pre-AI 过滤与去重改造（通用）
- [x] “硬丢弃”改为“可回溯聚合”：
  - 预过滤结果：落库但标记 `analysis_status=pre_ignored`
  - 去重结果：保留代表样本 + 记录 group 信息（其余作为成员计数）
- [ ] 高价值家族保护：即使命中在 tests/docs/examples，也至少进入“预过滤组”而非静默丢弃

## 6. 报告与指标
- [x] 报告按 `analysis_status` 分组：
  - 主指标（ok 且非低信号）
  - 低信号 hardcoded secret
  - 研判失败（timeout/tool_error/format_error/evidence_insufficient）
  - 预过滤/去重聚合
- [x] 生成 `metrics.json`（机器可读）：per-rule/per-family/per-status 统计

## 7. Benchmark 回归与验收
- [x] 运行 NodeGoat / juice-shop / dvna 三个 benchmark，产出 metrics.json
- [x] 检查 AC：Timeout/ToolError 占比、关键家族 High/Medium 稳定性、结果一致性
- [x] 记录“仍不稳定的规则/家族”的失败模式分布，进入下一轮迭代

## 8. CodeQL 查询覆盖补强
- [x] 将客户端 XSS 查询集补充为 `Xss.ql`、`StoredXss.ql`、`ReflectedXss.ql`、`UnsafeHtmlConstruction.ql`、`ExceptionXss.ql` 与必要的自定义查询
- [x] 为 Angular 新式 `inject(...)`、`DomSanitizer.bypassSecurityTrustHtml(...)` 等现代前端模式补充自定义规则或库建模
- [x] 若 benchmark 缺少 `postMessage` 样本，补充独立 qltest/样例，验证 `PostMessageStar`、`PostMessageBroadTargetOrigin`、`MissingOriginCheck`
- [x] 对新增/改进查询补充 qltest，并纳入回归
