# 全量规则覆盖验收矩阵

本矩阵覆盖 `selected_queries_client.txt` 与 `selected_queries_server.txt` 中当前启用的全部规则，用于回答三件事：

1. 每条规则当前有没有可复验证据。
2. 证据是“已确认漏洞样本 / 修复前后对照 / 安全负样本 / qltest / benchmark 辅助命中”中的哪一类。
3. 当前缺口到底在规则层、AI 闭环层还是样本层。

状态说明：

- `已验证`：已有可复验正向证据，且至少有 qltest 或稳定回归保护。
- `部分验证`：已有命中和部分证据，但仍缺少关键样本、负样本或误报收敛。
- `仅回归验证`：当前主要依赖 qltest 或独立样例，尚未拿到已确认漏洞样本。
- `未验证`：当前缺少足够证据，不能宣称规则已达标。

## 当前规则状态

| 规则 ID | 侧别 | 查询 | 当前证据 | 当前状态 | 主要缺口 |
| --- | --- | --- | --- | --- | --- |
| `js/xss` | client | `Xss.ql` | `dvna-client` benchmark 稳定命中 `views/app/products.ejs`，`DomBasedXss` upstream qltest 通过 | 已验证 | 仍可补更多前端框架正样本，增强对非模板场景的证明 |
| `js/xss-through-dom` | client | `XssThroughDom.ql` | upstream qltest 通过，已纳入 DOM XSS 专项 benchmark 查询集 | 部分验证 | 仍缺专门针对 DOM 文本重解释的真实正样本 |
| `js/stored-xss` | client | `StoredXss.ql` | upstream qltest 通过，已纳入 DOM XSS 专项 benchmark 查询集 | 部分验证 | 仍缺独立真实正样本与负样本矩阵 |
| `js/reflected-xss` | client | `ReflectedXss.ql` | upstream qltest 通过，`dvna-client` 共享 capability 已形成真实正样本闭环 | 部分验证 | 仍缺修复前后对照和规则级安全负样本 |
| `js/html-constructed-from-input` | client | `UnsafeHtmlConstruction.ql` | upstream qltest 通过，`anode`/`n8n` 已纳入专项 benchmark 候选与负样本 | 部分验证 | 通用查询仍未稳定命中 `anode` 真实样本，需继续补模型或依赖框架专用规则 |
| `js/xss-through-exception` | client | `ExceptionXss.ql` | upstream qltest 通过，已纳入 DOM XSS 专项 benchmark 查询集 | 部分验证 | 仍缺独立真实正样本 |
| `js/angular-unsafe-trust-bypass` | client | `UnsafeAngularTrustBypass.ql` | `juice-shop-client` benchmark 命中 9 条，专项 qltest 通过 | 已验证 | 仍可补安全负样本回归，避免把“风险模式”混入“确认漏洞” |
| `js/react-unsafe-html` | client | `UnsafeReactHtml.ql` | `anode-client` 真实样本稳定命中 `SvgOutput.tsx`，专项 qltest 通过，`strapi` 安全预览样本路径未命中 | 已验证 | 仍可补更多 `sanitizeHtml` / `DOMPurify` 别名写法负样本 |
| `js/html-fragment-parsing-from-input` | client | `UnsafeHtmlFragmentParsing.ql` | `anode-client` 真实样本稳定命中 `HtmlOutput.tsx`，专项 qltest 通过 | 已验证 | 仍可补更多 DOM parser / Range API 变体 |
| `js/vue-unsafe-html` | client | `UnsafeVueHtml.ql` | 专项 qltest 通过，`directus` 安全负样本路径未命中 | 仅回归验证 | 仍缺已确认漏洞样本或修复前后对照 |
| `js/command-line-injection` | client/server | `CommandInjection.ql` | `dvna` 稳定命中 | 已验证 | 仍可补一组修复前后对照增强通用性证明 |
| `js/code-injection` | client/server | `CodeInjection.ql` | `NodeGoat` / `dvna` / `juice-shop` 稳定命中 | 已验证 | 仍可补更明确的客户端侧独立样本 |
| `js/code-injection-dynamic-import` | client/server | `CodeInjectionDynamicImport.ql` | 独立 qltest 已本地复跑通过；跨仓库真实扫描（`anode`、`loopback-next`）仍为 `0`，当前未发现远程输入驱动 `dynamic import` / `Worker` 入口的真实业务正样本 | 仅回归验证 | 缺已确认样本、真实负样本与跨仓库泛化证据 |
| `js/env-value-injection` | client/server | `EnvValueInjection.ql` | 独立 qltest 已本地复跑通过；跨仓库真实扫描仍为 `0`，当前未发现远程输入写入 `process.env` value 的真实业务链 | 仅回归验证 | 缺已确认样本、真实负样本与跨仓库泛化证据 |
| `js/env-key-and-value-injection` | client/server | `EnvValueAndKeyInjection.ql` | 独立 qltest 已本地复跑通过；跨仓库真实扫描仍为 `0`，当前未发现远程输入同时控制 `process.env` key/value 的真实业务链 | 仅回归验证 | 缺已确认样本、真实负样本与跨仓库泛化证据 |
| `js/path-injection` | client/server | `TaintedPath.ql` | `juice-shop` 多次命中；最新校验中同一规则已拆出 `confirmed=9`、`review_only=2` | 部分验证 | 规则本身会混入“不可利用/疑似误报”项，缺独立正负样本与更严格判定口径 |
| `js/unsafe-deserialization` | client/server | `UnsafeDeserialization.ql` | `dvna --server` 在 `20260519_174903` 与 `20260522_114235` 两次真实复验中均稳定命中 `node-serialize.unserialize(...)`，报告为 `High`、`可利用性=是`；规则实现仅补充通用 `node-serialize` sink 建模，无仓库特判 | 已验证 | 仍可补独立 qltest 或第二个真实仓库样本，增强跨项目泛化证明 |
| `js/prototype-polluting-assignment` | client/server | `PrototypePollutingAssignment.ql` | `prototype-pollution-common-app` 命中，`juice-shop` 命中，upstream 测试已参考 | 已验证 | 仍可补更明确的安全负样本矩阵 |
| `js/prototype-pollution` | client/server | `PrototypePollutingMergeCall.ql` | `prototype-pollution-common-app` 命中 | 已验证 | 仍可补修复前后对照样本 |
| `js/prototype-pollution-utility` | client/server | `PrototypePollutingFunction.ql` | `prototype-pollution-common-app` 命中 | 已验证 | 仍可补修复前后对照样本 |
| `js/prototype-pollution-unsafe-property-name` | client/server | `PrototypePollutionUnsafePropertyName.ql` | `prototype-pollution-common-app` 命中 2 条，独立 qltest 通过，`juice-shop` 亦有命中 | 已验证 | 仍需把“可利用”与“仅危险模式”在统计上彻底分开 |
| `js/cross-window-information-leak` | client | `PostMessageStar.ql` | `PostMessageStar` qltest 通过；`Ghost --client` (`output/Ghost/20260519_171940`) 已在 `gh-billing-iframe.js` 产出规则命中，AI 报告明确识别 owner identity token 与 ownerUser 信息经 `postMessage(..., '*')` 外发，但当前统计仍记为 `evidence_insufficient` | 部分验证 | 缺公开修复前后对照或更直接的产品级确认口径，需把 `Ghost` 这条真实命中正式收敛进客户端评估结果 |
| `js/postmessage-broad-target-origin` | client | `PostMessageBroadTargetOrigin.ql` | `run_postmessage_benchmarks.py` 已在 `anode`、`n8n`、`Strapi` 上稳定命中真实样本；`PostMessageBroadTargetOrigin` qltest 通过 | 已验证 | 仍缺高质量安全负样本，当前统一基线更多覆盖真实正样本 |
| `js/missing-origin-check` | client | `MissingOriginCheck.ql` | `run_postmessage_benchmarks.py` 已在 `anode`、`n8n`、`Strapi` 上稳定命中，并在 `Directus` sameOrigin 安全样本上压到 0；qltest 通过 | 已验证 | 后续可再补一组非 `sameOrigin` 风格的安全白名单负样本 |
| `js/postmessage-to-dom-xss` | client | `PostMessageToDomXss.ql` | 联合 qltest 已覆盖直接 sink、state/props、动态对象分发、跨模块与 lazy 组件链路；`run_postmessage_benchmarks.py` 已在 `anode` 的 `SingleOutput.tsx` 上命中真实正样本，`Directus` 安全样本为 0 | 已验证 | 仍可继续补 `n8n` / `Strapi` 一类更长消息分发链，提升跨仓库泛化证明 |
| `js/hardcoded-credentials` | client/server | `HardcodedCredentials.ql` | `dvna`、`juice-shop` 均有命中；最新校验中 `confirmed=3`、`review_only=10` | 部分验证 | 测试夹具/样例噪声较大，缺更强负样本与规则级降噪策略 |
| `js/suspicious-hardcoded-secret-assignment` | client/server | `HardcodedSecretAssignment.ql` | `NodeGoat` / `dvna` / `juice-shop` 均有命中；但大量测试目录结果被预过滤 | 部分验证 | 当前仍依赖大规模预过滤，缺更精确的规则级/评估级负样本证明 |
| `js/build-artifact-leak` | client | `BuildArtifactLeak.ql` | upstream `BuildArtifactLeak.qlref` 已本地复跑通过；跨仓库真实扫描仍为 `0`，现有 `anode`/公开 sourcemap 候选更适合作为后续人工验证线索，尚未形成自然命中闭环 | 仅回归验证 | 缺真实正样本、真实负样本与可复验的业务级构建泄露样本 |
| `js/password-in-configuration-file` | client | `PasswordInConfigurationFile.ql` | `juice-shop` 多次命中；最新校验中 `confirmed=16`、`review_only=2` | 部分验证 | 缺独立负样本与“默认凭据真实可利用”对照样本 |
| `js/request-forgery` | server | `RequestForgery.ql` | `NodeGoat` / `juice-shop` 稳定命中 | 已验证 | 需把高价值统计统一纳入 `request_forgery` 家族，避免指标漏算 |
| `js/sql-injection` | server | `SqlInjection.ql` | `NodeGoat` / `dvna` / `juice-shop` 稳定命中 | 已验证 | 仍可补修复前后对照，增强通用性证明 |
| `js/zipslip` | server | `ZipSlip.ql` | `juice-shop` 稳定命中 | 已验证 | 仍可补修复前后对照样本 |

## 当前总缺口

### 样本缺口

- `js/cross-window-information-leak` 已在 `Ghost/gh-billing-iframe.js` 观察到真实规则命中和较完整代码证据链，但当前仍缺公开修复前后对照或正式 benchmark 级确认，尚未升级为“已验证”。
- `dynamic import`、`env injection`、`build artifact leak` 已有 qltest 回归基线，但仍缺真实业务正样本与负样本，当前只能算回归验证，不足以宣称实战闭环。
- DOM XSS 主干能力已形成专项基线：`js/xss` 与新增 framework sink 规则已有 A 级真实样本闭环；当前主要缺口收敛到 `js/xss-through-dom`、`js/stored-xss`、`js/reflected-xss`、`js/vue-unsafe-html` 的独立真实样本。

### 规则层缺口

- `js/path-injection` 会同时覆盖真实可利用链路和“链路不完整/白名单约束”的场景，仍需更好地区分规则命中与最终漏洞成立。
- `js/hardcoded-credentials` 与 `js/suspicious-hardcoded-secret-assignment` 仍存在较多测试夹具与样例噪声，需要更强负样本与更精细降噪。

### AI 闭环与统计口径缺口

- 旧版统计把 `ok` 近似当成“漏洞成立”，会混入 `可利用性=否` 的记录；本轮已开始修正，新增 `confirmed_vulnerabilities` 与 `review_only` 维度。
- 高价值统计此前漏算 `request_forgery` 家族，本轮已修正到 metrics 代码中。
- 仍需把新的统计口径应用到正式回归产物，而不仅是校验目录。

## 近期验证基线

- `juice-shop --client` 精度校验样本：`output/validation/juice-shop-client-accuracy-check-v3`
  - `ok=62`
  - `confirmed=40`
  - `review_only=22`
- `client_rule_evaluation` 拆分后评估：`output/validation/client-rule-evaluation-20260427-postmessage-split.json`
  - `js/postmessage-broad-target-origin = validated_real_and_regression`
  - `js/missing-origin-check = validated_real_and_regression`
  - `js/cross-window-information-leak = validated_regression_real_candidates_pending`
- `juice-shop --server` 最新回归：`output/juice-shop/20260426_224925`
  - `ok=44`
  - `failed=0`
  - `js/request-forgery=1`
  - `js/sql-injection=7`
  - `js/prototype-pollution-unsafe-property-name=5`
- `NodeGoat --server` 验收回归：`output/NodeGoat/20260519_161130`
  - `ok=12`
  - `failed=0`
  - `confirmed=11`，`review_only=1`
  - `js/code-injection=4`、`js/sql-injection=2`、`js/request-forgery=1`
- `juice-shop --server` 验收回归：`output/juice-shop/20260519_161130`
  - `ok=41`
  - `failed=0`
  - `confirmed=22`，`review_only=19`
  - `js/sql-injection=7`、`js/request-forgery=1`、`js/zipslip=1`、`js/code-injection=2`
- `dvna --server` 验收回归：`output/dvna/20260522_114235`
  - `ok=6`
  - `failed=0`
  - `confirmed=4`，`review_only=2`
  - `js/command-line-injection=1`、`js/code-injection=1`、`js/sql-injection=1`、`js/unsafe-deserialization=1`
  - `high_value_confirmed=4`，其中 `command_injection` 与 `unsafe_deserialization` 均为 `High`
- `anode --server` 泛化实测：`output/anode/20260519_171103`
  - `ok=4`
  - `failed=0`
  - 仅出现 `js/hardcoded-credentials=4`
  - `js/code-injection-dynamic-import`、`js/env-value-injection`、`js/env-key-and-value-injection`、`js/unsafe-deserialization` 仍为 `0`
- `loopback-next --server` 泛化实测：`output/loopback-next/20260519_171103`
  - `ok=15`
  - `failed=0`
  - `confirmed=1`（`js/request-forgery=1`）
  - `js/code-injection-dynamic-import`、`js/env-value-injection`、`js/env-key-and-value-injection`、`js/unsafe-deserialization` 仍为 `0`
- `Ghost --client` 泛化实测：`output/Ghost/20260519_171940`
  - `ok=26`
  - `evidence_insufficient=1`
  - 主命中为 `js/react-unsafe-html=21`、`js/xss-through-dom=5`
  - `js/cross-window-information-leak=1`，命中 `ghost/admin/app/components/gh-billing-iframe.js`，但当前统计口径仍将其记为 `evidence_insufficient`
- 跨仓库规则级统计（`NodeGoat`、`dvna`、`juice-shop`、`anode`、`loopback-next`、`Ghost`；以最新 `dvna` 复验结果回填）：
  - `js/code-injection-dynamic-import=0`
  - `js/env-value-injection=0`
  - `js/env-key-and-value-injection=0`
  - `js/build-artifact-leak=0`
- 本轮仍未满足的验收缺口：
  - `js/code-injection-dynamic-import`、`js/env-value-injection`、`js/env-key-and-value-injection`、`js/build-artifact-leak` 在新增真实仓库泛化实测中仍为 `0`；虽然 qltest 已可复跑，但仍只达到“仅回归验证”，没有真实业务闭环。
- `prototype-pollution-common-app`：`output/prototype-pollution-common-app/20260426_150009`
  - 四类原型污染核心模式均已验证
