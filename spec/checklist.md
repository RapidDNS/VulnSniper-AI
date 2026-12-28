# 验收检查清单（可执行）

## 通用性

- [x] 未引入任何基于特定 benchmark 仓库名/文件路径/函数名的硬编码特判
- [x] 工具默认只在 `source_root` 下读取/搜索，越界路径会返回明确错误

## 稳定性与容错

- [x] Action 误触发被消除：仅在存在 `Action:` 行时触发工具调用
- [x] JSON 解析健壮：支持 \`\`\`json 代码块与混杂文本提取
- [x] 工具调用具备预算（max\_files/max\_seconds/max\_output），不会在大仓库卡死
- [x] 所有异常路径都有可观测输出：Timeout/ToolError/FormatError/EvidenceInsufficient

## 准确性（Benchmark）

- [x] NodeGoat：至少稳定识别 1 个明确高价值注入链（如代码注入/SSRF/NoSQL 等）为 High/Medium，且多次运行一致
- [x] juice-shop：至少稳定识别 SSRF、SQLi/NoSQL 注入、ZipSlip/路径问题中的关键项为 High/Medium，且超时降级不成规模
- [x] dvna：至少稳定识别命令注入与反序列化链为 High/Medium，且无超时降级
- [x] 关键家族（命令注入/代码注入/SQLi/SSRF/反序列化/ZipSlip/DOM XSS）在 benchmark 或独立验证样例上 High/Medium 命中稳定
- [x] 客户端 XSS 查询集能命中 juice-shop 中的 `DomSanitizer.bypassSecurityTrustHtml(...)` 等明确挑战点
- [x] `postMessage` 相关规则在 benchmark 或独立 qltest 样例上有稳定命中，缺样例时明确标记为 N/A 而非默默跳过
- [x] 客户端规则评估结果能区分“真实样本命中”“仅 qltest 验证”“当前 benchmark 缺样本”，而不是把 0 命中直接判定为规则失效

## 结果可解释性

- [x] 报告按状态分组：主指标、低信号、研判失败、预过滤、去重聚合
- [x] 输出 metrics.json：per-rule/per-family/per-status 的计数，便于回归对比
