# VulnSniper-AI 通用准确性提升规格（Benchmark 保证）

## 背景与目标

系统当前流程为：CodeQL 扫描得到 SARIF results → 预过滤/去重 → AI 多轮取证研判 → 写入 SQLite → 生成报告。用户期望的首要目标是：在不针对单一 benchmark 做特化适配的前提下，对“已支持的漏洞类型/规则集合”做到稳定、可复现、低漏报的研判与报告输出，且在基准靶场（NodeGoat / juice-shop / dvna 等）上能体现出合理的准确性与召回。

本规格聚焦“AI 研判层”的通用能力建设：减少因超时、工具取证失败、解析脆弱、预过滤误杀导致的高价值漏判；并建立可量化的基准评测体系，持续回归。

## 范围

### In-Scope
- 通用 AI 研判能力增强（与目标项目无关，不做针对某个仓库的硬编码规则）
  - 工具取证协议与容错（Action/JSON 解析健壮性、工具能力/预算、安全边界）
  - “高价值结论必须取证”的门禁机制强化与稳定性
  - 将 CodeQL 规则元信息作为先验提示（规则精度/安全分等）以提升收敛效率
  - 研判失败模式可观测化（超时/工具失败/证据不足等）与对报告/统计的影响隔离
- Pre-AI 过滤/去重策略通用化：降低误杀高价值告警概率，同时保持降噪
- Benchmark 评测基线与回归机制（可复现、可量化、可扩展）

### Out-of-Scope（本阶段不做）
- 针对某个单独仓库的特化白名单/黑名单
- 真实漏洞 PoC 的自动化利用执行（仅做静态证据链闭合与可利用性判定）

### Query Coverage Policy
- 当 benchmark 或真实目标中的明确漏洞类型未被当前查询集合检出时，允许扩充 `selected_queries_client.txt` / `selected_queries_server.txt`，以及新增/改进自定义 CodeQL 查询。
- 规则改进必须满足通用性要求：不得依赖特定仓库名、固定路径、挑战名或函数名硬编码命中。
- 对新增规则必须补充最小可执行测试（qltest/样例）与 benchmark 回归验证。

## 术语
- “支持的规则/漏洞类型”：由 `selected_queries_client.txt` 与 `selected_queries_server.txt` 实际启用的查询集合所覆盖的 `ruleId`/`@id`。
- “漏报（AI 研判层）”：CodeQL 已产生 finding，但 AI 由于失败/误判导致：
  - 1) 未在最终报告中呈现为应有的高价值等级（Medium/High/Critical），或
  - 2) 被预过滤/去重误丢，或
  - 3) 以“超时/工具失败”降级为 Low 且无可追溯原因分组。

## 需求（Functional Requirements）

### FR1：研判输出稳定性
- 对同一输入（同一 SARIF 结果与相同源码树），多次运行输出应满足：
  - 结果条数稳定（除非启用随机采样/聚合策略，需记录策略版本）
  - 关键高价值问题（如 RCE/SQLi/SSRF/反序列化/命令注入等）不应因解析脆弱、格式漂移而随机降级

### FR2：失败模式“可见且可统计”
- 任何导致 Low 的“系统性原因”必须可被程序化识别并在报告中分组展示：
  - Timeout（单条研判超时）
  - ToolError（工具调用失败/取证失败）
  - EvidenceInsufficient（证据不足/链路不完整/上下文不足）
  - FormatError（模型输出不符合协议导致无法解析）
- 上述分组不改变风险本身，但用于衡量“AI 漏判风险”并驱动改进。

### FR3：工具取证能力通用增强
- 工具集合必须满足通用项目结构，不依赖某个 repo 的固定路径：
  - 支持稳定的文本搜索（避免正则 ReDoS、降低失败率）
  - `read_source_code` 支持大文件的分段读取（避免全量 readlines）
  - 工具输出必须可截断且带统计信息（扫描文件数、命中数、截断原因）
  - 工具必须具备资源预算（最大耗时/最大文件数/最大字节数）避免卡死

### FR4：Action/JSON 协议更健壮
- 仅当存在严格的 `Action:` 行时才进入工具调用分支，避免误触发。
- JSON 解析需能从代码块/夹杂文本中提取出首个合法 JSON 对象。
- 允许工具参数以 `dict` 形式提供（减少 LLM 输出格式错误导致的 ToolError）。

### FR5：利用 CodeQL 元信息提升收敛与通用先验
- 解析 SARIF `runs[].tool.driver.rules[]`，提取并附加到 finding：
  - `security-severity`、`precision`、`defaultConfiguration.level`、`name/description`
- AI 提示中展示这些字段，用于：
  - 决策“优先补证据的 finding”
  - 在证据链有限时做更一致的保守/激进策略（仍需工具取证门禁）

### FR6：Pre-AI 降噪不应造成不可见漏报
- 路径忽略与去重策略必须“可回溯”，不能静默丢失信息：
  - 对被忽略/被折叠的结果保留聚合信息（计数、代表样本、原因）
  - 对高价值家族（RCE/SQLi/SSRF/反序列化等）提供保护阈值：即使位于测试/示例目录，也应进入“可回溯输出”（至少进入“预过滤组”）

### FR7：Benchmark 准确性与漏报可量化保证
- 建立 benchmark 评测基线：
  - 以“规则覆盖”维度：每个 `rule_id` 在 benchmark 上至少出现一次可验证样本（若 benchmark 不含则标记为 N/A）
  - 以“漏洞家族”维度：关键家族（命令注入/代码注入/SQLi/SSRF/反序列化/路径/原型污染/硬编码凭据）有最小召回与最小高价值命中要求
- 回归输出生成机器可读的指标 JSON（供 CI/人工对比）

### FR8：前端漏洞覆盖补强
- 客户端查询集必须覆盖 DOM XSS、stored/reflected XSS、unsafe HTML construction、postMessage 风险（宽目标 origin、`*`、缺失 origin 校验）等前端高价值类型。
- 对 Angular/现代前端常见模式（如 `inject(...)`、`DomSanitizer.bypassSecurityTrustHtml(...)`）若上游规则漏检，应通过自定义 CodeQL 查询或库建模补足。
- 若某 benchmark 不包含某类漏洞（如 postMessage），需要通过独立样例/qltest 保证该规则族仍可验证，不得简单以“未命中”替代“已验证”。

## 非功能需求（Non-Functional Requirements）
- 通用性优先：不得引入基于具体 repo 名称/文件路径/函数名的硬编码特判。
- 资源可控：在大仓库上工具调用必须有预算，单条研判不会无限占用 CPU/IO。
- 安全边界：工具默认只允许在 `source_root` 下读取/搜索，避免越界读取系统文件。
- 可观测性：关键阶段与失败原因必须写入结构化字段或可解析文本。

## 方案概述（Design Overview）

### 1) 分层“AI 漏判风险”模型
- 将 AI 导致的低质量结果拆成可度量的失败模式（Timeout/ToolError/EvidenceInsufficient/FormatError）。
- 报告与指标同时输出：
  - 风险结果（High/Medium/Low）
  - 失败模式计数（用于估算漏判概率与后续优化优先级）

### 2) 工具层增强（稳定性优先）
- 增加 `search_code_text`（非正则）作为默认搜索工具。
- `search_code_regex` 加入输入长度限制、扫描耗时/文件数预算、输出截断标识。
- `read_source_code` 改为流式读取并限制最大行数返回。
- `list_directory_files` 加入 max_files/max_seconds 与截断标识。

### 3) 协议层增强（减少 LLM 输出脆弱性）
- Action 检测：仅匹配行首 `Action:`，避免误触发。
- JSON 解析：支持 ```json 代码块与混杂文本提取。
- Tool 参数：支持 `tool({"key":...})` 形式，降低输出错误率。

### 4) 先验信息注入（但不替代取证）
- 从 SARIF rule 表提取的 security-severity/precision 等，作为 AI 的先验提示，帮助其：
  - 更快判断是否需要继续取证
  - 对同类结果更一致地给出评级
- 保持硬门禁：任何 Medium/High/Critical 或 exploitable=true 结论必须至少一次工具取证。

### 5) 评测体系（Benchmark Harness）
- 为每次 benchmark run 输出：
  - per-rule 命中数、per-family 命中数
  - per-failure-mode 计数
  - “高价值家族”的 High/Medium 命中统计
- 引入“基准期望清单”文件（以 family/rule_id 为主，不绑定具体路径），用于判定是否漏报与回归对比。

## 验收标准（Acceptance Criteria）
- AC1：在 juice-shop、dvna、NodeGoat 三个 benchmark 上，AI 研判不再出现“批量超时降级”现象（Timeout 占比低个位数）。
- AC2：高价值家族（命令注入/代码注入/SQLi/SSRF/反序列化/Zip Slip/DOM XSS）在 benchmark 或独立验证样例上稳定输出 High/Medium（多次运行结果一致性显著提升）。
- AC3：所有“低质量 Low”必须可解释：报告中可按失败模式分组统计，不再混入普通 Low。
- AC4：工具调用具备预算且不会因 regex/目录扫描导致卡死；并能在大仓库上稳定运行。
- AC5：实现不依赖 benchmark 仓库特化逻辑；对任意目标仓库同样生效。
- AC6：客户端查询集中的 DOM XSS / postMessage 类型具备回归样例；juice-shop 等包含明确样例的 benchmark 上应有命中，缺样例的类型以 qltest/独立样例验证为准。
