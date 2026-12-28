# 客户端规则评估方法

本文件回答三个问题：

1. 如何确认客户端规则是有效的。
2. 如何确认客户端规则不是“为了规则而造样例”。
3. 如何量化当前效果，而不是只看一次命中结果。

## 目标

客户端规则评估不再使用“有告警就算有效”的标准，而是使用三类证据同时判断：

- 真实正样本：真实 benchmark 或独立真实 JS/TS 应用中，规则稳定命中实际存在的漏洞模式。
- 真实负样本：真实代码中存在相似写法，但因有白名单、origin 校验、denylist、防护分支等约束而不应告警。
- 回归样例：qltest 用于保证规则修改后不回退，但 qltest 只能作为补充证据，不能替代真实样本。

## 样本分类

不是所有纳入样本池的开源仓库都等价于“确认存在漏洞”。评估时必须区分：

- 已确认漏洞样本：
  - 来自已知脆弱 benchmark、公开挑战、已披露漏洞场景，或已通过人工复核确认可利用。
  - 这类样本用于评估召回，最能证明“规则能抓到真实问题”。
- 风险模式候选样本：
  - 代码呈现真实世界常见危险模式，例如 `postMessage(..., '*')`、未校验 `event.origin`、`bypassSecurityTrustHtml(...)`。
  - 这类样本不自动等价于“仓库存在可利用漏洞”，只能说明它适合做进一步验证和人工研判。
- 安全负样本：
  - 代码存在相似 API 或相似数据流，但具备明确防护，例如严格 origin 校验、HTML sanitize、denylist/allowlist。
  - 这类样本用于评估误报，不能用来证明召回。

结论要求：

- 只有“已确认漏洞样本”的命中，才可以直接作为“规则抓到了真实漏洞”的强证据。
- “风险模式候选样本”的命中，只能作为规则对真实世界危险模式敏感的证据，仍需人工复核或进一步验证。
- “安全负样本”上的不命中，才可以作为“规则没有明显泛滥误报”的证据。

## 证据等级

- A 级：有真实正样本命中，且有 qltest 回归，必要时还有真实负样本验证。
- B 级：有真实正样本命中，但负样本主要依赖 qltest 或人工核验。
- C 级：当前 benchmark 缺少真实样本，只能靠 qltest，状态应标记为“样本缺失”，不能包装成“已在真实环境验证”。
- D 级：既没有真实样本，也没有稳定 qltest，应视为未完成验证。

## 评估原则

- 不按仓库名、路径名、挑战名写特判。
- 不用“专门为某条规则量身定做”的非真实代码作为唯一依据。
- 优先使用真实框架中的真实 API 用法，例如：
  - Angular `DomSanitizer.bypassSecurityTrustHtml(...)`
  - 浏览器 `postMessage(...)` / `message` 事件处理
  - 通用 JS 动态属性写入、递归 merge、deep setter
- 当 benchmark 缺少某类样本时，必须明确标记“缺样本”，而不是把 0 命中直接解释成规则失效。

## 当前通用做法

- 使用 `selected_queries_client.txt` 中实际启用的规则作为评估范围。
- 使用 `spec/client_rule_evidence.json` 声明每个能力组的：
  - 对应 rule_id
  - 真实样本来自哪个 workspace
  - 最低命中要求
  - 对应 qltest 目录
  - 当前是否缺少真实 benchmark 样本
  - 已发现但尚未跑批的真实仓库候选位点
- 用一次真实扫描的 workspace 手工汇总：
  - benchmark 中的 `ok` 命中数
  - qltest 是否通过
  - 当前证据等级
  - 是否属于“样本缺失”而非“规则失效”

## 真实样本池

- `spec/client_real_sample_catalog.md` 记录已核实的真实前端样本池。
- 当前已整理：
  - postMessage/message handler：anode、Ghost、n8n、Strapi、Directus
  - DOM XSS / dangerous HTML trust：anode、juice-shop、n8n、directus、strapi
- 样本池既包含正样本，也包含负样本，用于同时评估召回与误报。

## 当前适用范围

- Angular trust bypass：应在真实 benchmark 命中，且 qltest 通过。
- postMessage：`anode`、`n8n`、`Strapi` 与 `Directus` 已形成专项 benchmark，其中 `js/postmessage-to-dom-xss` 也已拿到真实正样本与安全负样本。
- Prototype Pollution：虽然它在客户端查询集内，但更适合用独立真实 JS benchmark 做共享规则验证，不强行要求当前前端 benchmark 必须命中。

## 评估输出应该怎么看

- `validated_real_and_regression`：
  - 说明真实样本命中满足要求，且 qltest 通过。
- `validated_regression_only_sample_gap`：
  - 说明规则本身有稳定回归，但当前 benchmark 缺少真实样本，不能据此宣称已完成真实环境验证。
- `insufficient_real_evidence`：
  - 说明应有真实样本，但当前没有达到最低命中要求，需要继续补规则或补样本。
- `insufficient_regression_evidence`：
  - 说明规则即使在真实样本上有表现，也缺少稳定回归保护。

## 建议流程

1. 先运行真实 benchmark 或独立真实应用，产出 `metrics.json` / `vuln_results.db`。
2. 再运行客户端规则评估脚本，统一读取真实 workspace 和 qltest。
3. 把结果写入覆盖矩阵，而不是手工口头判断。
4. 只有达到 A/B 级证据的能力组，才可以说“规则有效且经过真实验证”。

### DOM XSS 专项基线

- DOM XSS 用 `python main.py <source> --client` 扫描真实样本，再查看 workspace 里的 `metrics.json`。
- 当前默认基线包含：
  - 正样本：`juice-shop-client`（Angular trust bypass）、`dvna-client`（真实模板输出 XSS）
  - 负样本：`n8n-safe-html`、`directus-safe-html`、`strapi-safe-html`
- `postMessage -> DOM XSS` 联合查询已补充独立 qltest，并在 `anode-postmessage` 中命中 `packages/components/src/outputs/SingleOutput.tsx` 的真实正样本；`Directus` 安全样本保持 0。
- 对于 React/Vue 富文本渲染类样本，如果当前通用查询尚未闭环，应先保留在 benchmark 清单中但关闭默认执行，待框架专用查询补齐后再重新启用。

### postMessage 专项基线

- postMessage / cross-window messaging 用 `python main.py <source> --client` 扫描真实样本，再查看 workspace 里的 `metrics.json`。
- 当前默认专项基线包含：
  - 正样本：`anode-postmessage`、`n8n-postmessage`、`strapi-postmessage`
  - 负样本：`directus-postmessage-safe`
- 该基线当前已同时验证 `js/postmessage-broad-target-origin`、`js/missing-origin-check` 与 `js/postmessage-to-dom-xss` 的真实命中；其中 `js/postmessage-to-dom-xss` 已在 `anode` 的 `message -> outputs/notebookData -> SingleOutput.tsx` 链路上稳定命中，并在 `Directus` 安全样本上保持 0。
