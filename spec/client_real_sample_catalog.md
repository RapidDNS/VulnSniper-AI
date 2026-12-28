# 客户端真实样本清单

本清单只记录真实仓库中的前端代码样本，用于客户端规则评估。

使用原则：

- 优先记录真实业务代码，而不是手写演示片段。
- 同时保留正样本和负样本。
- 一个样本应尽量只承载一种主要验证目的，避免解释混乱。

## postMessage / message handler

### 已确认漏洞样本

- anode | [comms.ts](scan-targets/anode/packages/components/src/outputs/comms.ts) + [SvgOutput.tsx](scan-targets/anode/packages/components/src/outputs/SvgOutput.tsx) + [worker.ts](scan-targets/anode/iframe-outputs/worker/worker.ts)
  - 模式：父子窗口双向 `postMessage(..., '*')`，接收端缺少 `origin` 校验，SVG 输出使用 `dangerouslySetInnerHTML`，iframe Worker 放宽 `CSP` 与 `frame-ancestors`
  - 分类：已确认漏洞样本
  - 价值：公开漏洞样本，可稳定验证 `js/postmessage-broad-target-origin`、`js/missing-origin-check` 与危险 HTML 渲染链路；当前发送内容未被 `PostMessageStar` 视为敏感数据源，不能直接作为 `js/cross-window-information-leak` 的强正样本

- anode | [App.tsx](scan-targets/anode/packages/notebook-preview/src/App.tsx) + [NotebookRenderer.tsx](scan-targets/anode/packages/notebook-preview/src/NotebookRenderer.tsx) + [SingleOutput.tsx](scan-targets/anode/packages/components/src/outputs/SingleOutput.tsx)
  - 模式：未校验 `message` 事件中的 notebook/output 数据，经 state、数组映射和富输出分发后进入 `SingleOutput` 渲染链，再落到危险 HTML 输出组件
  - 分类：已确认漏洞样本
  - 价值：可稳定验证 `js/postmessage-to-dom-xss` 的真实 `message -> state/props -> DOM sink` 长链路，而不只停留在独立 qltest

### 已确认漏洞样本（模板输出）

- Ghost | [gh-billing-iframe.js](scan-targets/Ghost/ghost/admin/app/components/gh-billing-iframe.js)
  - 模式：`window.addEventListener('message', ...)` + `iframeURL.includes(event.origin)` + `postMessage(..., '*')`
  - 分类：风险模式候选样本
  - 价值：真实 iframe 通信场景，既可验证 `js/postmessage-broad-target-origin`，也可作为 `js/cross-window-information-leak` 的强候选，因为会向 iframe 发送 token、owner 邮箱/姓名与升级状态；当前已被修复后的 `PostMessageStar` 查询命中 token 外发链，但仍缺公开已确认漏洞或修复前后对照

- Ghost | [gh-explore-iframe.js](scan-targets/Ghost/ghost/admin/app/components/gh-explore-iframe.js)
  - 模式：宽松 `origin` 校验 + `postMessage(..., '*')`
  - 分类：风险模式候选样本
  - 价值：真实前端嵌入场景，适合验证 broad target origin / 宽松 origin 校验

- n8n | [usePostMessageHandler.ts](scan-targets/n8n/packages/frontend/editor-ui/src/app/composables/usePostMessageHandler.ts)
  - 模式：发送 `postMessage(..., '*')`，接收只按 `data.includes('"command"')` 解析，不校验 `origin`
  - 分类：风险模式候选样本
  - 价值：真实业务型弱校验样本，适合验证 `js/missing-origin-check`

- n8n | [WorkflowPreview.vue](scan-targets/n8n/packages/frontend/editor-ui/src/app/components/WorkflowPreview.vue)
  - 模式：向 iframe `postMessage(..., '*')`，配套接收侧缺少 origin 校验
  - 分类：风险模式候选样本
  - 价值：可与 `usePostMessageHandler.ts` 组成前后配套样本

- Strapi | [previewScript.ts](scan-targets/strapi/packages/core/content-manager/admin/src/preview/utils/previewScript.ts)
  - 模式：`window.addEventListener('message', ...)` 但未校验 `event.origin`
  - 分类：风险模式候选样本
  - 价值：真实预览脚本场景，适合验证 `js/missing-origin-check`

### 负样本

- Ghost | [message-handler.js](scan-targets/Ghost/ghost/core/core/frontend/src/admin-auth/message-handler.js)
  - 模式：严格 `event.origin !== siteOrigin` 校验，回复时固定 `siteOrigin`
  - 分类：安全负样本
  - 价值：适合作为安全 handler 基线

- Ghost | [gh-site-iframe.js](scan-targets/Ghost/ghost/admin/app/components/gh-site-iframe.js)
  - 模式：精确 `origin` 比对 + 受控消息值
  - 分类：安全负样本
  - 价值：适合验证不误报

- Directus | [directus-frame.ts](scan-targets/directus/packages/visual-editing/src/lib/directus-frame.ts)
  - 模式：`sameOrigin(event.origin, this.origin)` 校验，发送固定 `this.origin`
  - 分类：安全负样本
  - 价值：适合作为双向 postMessage 安全封装负样本

- Directus | [editing-layer.vue](scan-targets/directus/app/src/modules/visual/components/editing-layer.vue)
  - 模式：监听 `message` 前先 `sameOrigin(...)`
  - 分类：安全负样本
  - 价值：真实 CMS iframe 通信负样本

- Strapi | [Preview.tsx](scan-targets/strapi/packages/core/content-manager/admin/src/preview/pages/Preview.tsx)
  - 模式：只接受来自 `iframe src.origin` 的消息，发送也固定 `origin`
  - 分类：安全负样本
  - 价值：真实预览页负样本

## DOM XSS / dangerous HTML trust

### 已确认漏洞样本

- juice-shop | [search-result.component.ts](scan-targets/juice-shop/frontend/src/app/search-result/search-result.component.ts) + [search-result.component.html](scan-targets/juice-shop/frontend/src/app/search-result/search-result.component.html)
  - 模式：`bypassSecurityTrustHtml(queryParam/description)` -> `[innerHTML]`
  - 分类：已确认漏洞样本
  - 价值：强正样本，Angular trust bypass

- juice-shop | [administration.component.ts](scan-targets/juice-shop/frontend/src/app/administration/administration.component.ts)
  - 模式：`feedback.comment = bypassSecurityTrustHtml(feedback.comment)`
  - 分类：已确认漏洞样本
  - 价值：真实评论内容 trust bypass

- juice-shop | [about.component.ts](scan-targets/juice-shop/frontend/src/app/about/about.component.ts)
  - 模式：拼接 HTML 后再 `bypassSecurityTrustHtml(...)`
  - 分类：已确认漏洞样本
  - 价值：真实富文本拼接正样本

- anode | [NotebookRenderer.tsx](scan-targets/anode/packages/notebook-preview/src/NotebookRenderer.tsx) + [HtmlOutput.tsx](scan-targets/anode/packages/components/src/outputs/HtmlOutput.tsx) + [SvgOutput.tsx](scan-targets/anode/packages/components/src/outputs/SvgOutput.tsx)
  - 模式：`output.data` 中的 HTML/SVG 经 `createContextualFragment(...)` 或 `dangerouslySetInnerHTML` 注入 DOM
  - 分类：已确认漏洞样本
  - 价值：真实公开样本，可验证 `UnsafeHtmlConstruction` 与危险 HTML/SVG 渲染链

### 负样本

- n8n | [RunDataHtml.vue](scan-targets/n8n/packages/frontend/editor-ui/src/features/ndv/runData/components/RunDataHtml.vue)
  - 模式：`sanitize-html(...)` 后写入 `srcdoc`
  - 分类：安全负样本
  - 价值：适合作为 `srcdoc` 安全负样本

- n8n | [n8n-html.ts](scan-targets/n8n/packages/frontend/@n8n/design-system/src/directives/n8n-html.ts)
  - 模式：`configuredSanitize(binding.value)` 后 `el.innerHTML = ...`
  - 分类：安全负样本
  - 价值：适合作为 `innerHTML` 安全负样本

- directus | [helper-text.vue](scan-targets/directus/app/src/interfaces/presentation-header/helper-text.vue)
  - 模式：`dompurify.sanitize(...)` 后 `v-html`
  - 分类：安全负样本
  - 价值：真实 Vue 富文本负样本

- strapi | [PreviewWysiwyg.tsx](scan-targets/strapi/packages/core/content-manager/admin/src/pages/EditView/components/FormInputs/Wysiwyg/PreviewWysiwyg.tsx)
  - 模式：`sanitizeHtml(...)` 后 `dangerouslySetInnerHTML`
  - 分类：安全负样本
  - 价值：真实 React 富文本负样本

### 风险模式候选样本

- dvna | [products.ejs](scan-targets/dvna/views/app/products.ejs) + [appHandler.js](scan-targets/dvna/core/appHandler.js)
  - 模式：`req.body.name` 经服务端拼入模板变量后，通过未转义 EJS sink `<%- output.searchTerm %>` 回显
  - 分类：已确认漏洞样本
  - 价值：已纳入 DOM XSS benchmark，可稳定验证通用 `js/xss` 在真实模板输出场景中的命中
