# Trailmark 扫描引擎（feature/trailmark-analyzer）

CodeQL 流水线保持不变，默认 `--engine codeql`。本分支增加 Trailmark 图分析引擎，用来替代 CodeQL 的「建库 + 查询」两步，后续 AI 研判 / SQLite / 报告 / 飞书告警复用原链路。

## 和 CodeQL 版的关系

- 默认行为不变：`python main.py --client <dir>` 仍走 CodeQL。
- 当前正在跑的 `batch_scanner.py` 不会切到 Trailmark。
- Trailmark 完成标记是 `sourcemap_output/<site>/.trailmark_scan_done`，与 `.client_scan_done` 分开。

## 依赖

默认安装不设置 `TRAILMARK_CMD`，`main.py` 和 `batch_scanner.py` 都走 CodeQL。要单独启用时，再在 `.env` 里写上本机的 Trailmark 命令，并填写 `TYPESAFE_API_KEY`。没有 `TRAILMARK_CMD` 时，`--engine trailmark` 会直接停下。

## 只扫已还原的 sourcemap

跳过 RapidDNS / httpx / SourceMap 提取，直接对 `sourcemap_output/` 做检测：

```bash
# 先看会扫哪些站
python scripts/scan_sourcemap_trailmark.py --dry-run

# 试跑 1 个站
python scripts/scan_sourcemap_trailmark.py --limit 1

# 全量（已完成的 CodeQL 扫描不影响，标记独立）
python scripts/scan_sourcemap_trailmark.py
```

单站：

```bash
python main.py --client --engine trailmark sourcemap_output/https__example.com
```

## 检测方式

1. `trailmark analyze --language javascript,typescript` 生成调用图。
2. 图上匹配常规 sink，以及非常规调用（JSBridge、动态 import、Worker、fetch 外带、深合并 gadget 等）。
3. 再扫源码赋值/字符串模式：图经常漏掉的 `innerHTML =`、`location =`、`dangerouslySetInnerHTML`、`v-html`、`postMessage(..., '*')`、`document.domain`、iframe `srcdoc` 等。
4. 若同一函数既调用 source 又调用 sink，单独打成 `js/source-to-sink-same-function` 给 AI。
5. 切片交给现有 `TriageAgent`。

Trailmark 不做 CodeQL 那种完整数据流证明。误报由 AI 研判消化，优先保证有价值的洞能进研判、能出报告。

## 常规 vs 非常规

常规：`eval` / `Function` / `innerHTML` / `document.write` / `postMessage` / cookie / storage / prototype。

非常规（前端泛语言里常见、CodeQL 默认规则不一定覆盖）：

- 容器桥：`WeixinJSBridge`、`mqq.`、`webkit.messageHandlers`、`QZFL`/`milo`、小程序 `wx.navigateTo`
- 框架 HTML：React `dangerouslySetInnerHTML`、Vue `v-html`、Angular `bypassSecurityTrustHtml`、jQuery `html/append`
- 导航与加载：`location =`、`window.open`、`navigation.navigate`、动态 `import()`、`new Worker`、Service Worker、`script.src`、`iframe.srcdoc`、`javascript:` URI、`base href`
- 其它：`document.domain`、深合并/setPrototypeOf gadget、`window.name`、BroadcastChannel、ReDoS、`sendBeacon`、硬编码 token/secret、弱随机数、WebRTC、Electron `executeJavaScript`、CSS 注入、DOM clobbering、Trusted Types `setHTMLUnsafe`

输入是任意本地源码目录（sourcemap 还原结果、webpack chunk、整站静态资源都可以）。下载 webpack 不在本仓库职责内。

流水线：

1. **Trailmark**：对目录建图 + 模式切片，高召回捞风险点。
2. **Jev（TypeSafe）**：按漏洞原理估计存在概率——攻击者 source、危险 sink、数据是否到达 sink、有无过滤、过滤能否绕过——综合为 `vuln_exists`。默认 ≥ 0.6 且不是 `not_a_vuln` 才交给 DeepSeek。阈值是概率闸门，不是按漏洞类型限额。Jev 没有搜代码工具，送的是命中点所在的小函数/语句，加上 origin/sanitize helper 全文。webpack 压成一行时只抽这一段，不把外层 IIFE/整包塞进去。
3. **DeepSeek**：只分析 Jev 认为漏洞存在概率达标的条，按概率从高到低，跨文件把链路追到闭合。
4. **验证器 / 飞书**：`.env` 里配置了 `FEISHU_WEBHOOK_URL`，且验证状态是 `locally_verified` 或 `structurally_verified` 时才推送。

筛选阶段不为省资源砍候选。只跳过 `node_modules` / `bower_components`。

