const assetState = {
  program: localStorage.getItem("vs_vendor") || "google",
  view: "overview",
  page: { hosts: 1, http: 1, stack: 1, scans: 1 },
  pageSize: 20,
  programs: [],
};

const VIEW_TITLE = {
  overview: "总览",
  hosts: "域名资产",
  http: "HTTP 资产",
  stack: "技术架构",
  scans: "扫描记录",
  findings: "检测结果",
};

function formQuery(formId, extra) {
  const form = $(formId);
  const params = new URLSearchParams();
  params.set("program", assetState.program);
  params.set("page", String(assetState.page[extra.view] || 1));
  params.set("page_size", String(assetState.pageSize));
  if (!form) return params;
  new FormData(form).forEach((value, key) => {
    if (value) params.set(key, String(value));
  });
  return params;
}

function pagerHtml(prefix, total, page) {
  const pages = Math.max(1, Math.ceil(total / assetState.pageSize));
  return `
    <button type="button" data-pager="${prefix}" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>上一页</button>
    <span class="muted">${page} / ${pages}</span>
    <button type="button" data-pager="${prefix}" data-page="${page + 1}" ${page >= pages ? "disabled" : ""}>下一页</button>
  `;
}

function flag(on) {
  return on ? '<span class="flag-on">有</span>' : '<span class="flag-off">无</span>';
}

function statusPill(code) {
  if (code == null || code === "") return '<span class="pill">—</span>';
  const n = Number(code);
  const kind = n === 200 ? "ok" : n >= 500 ? "bad" : n >= 400 ? "warn" : "ok";
  return `<span class="pill ${kind}">${esc(code)}</span>`;
}

function renderVendors() {
  const box = $("vendor-list");
  box.innerHTML = assetState.programs.map((item) => `
    <button type="button" data-vendor="${esc(item.id)}" class="${item.id === assetState.program ? "active" : ""}">
      ${esc(item.vendor)}
    </button>
  `).join("");
}

function setVendor(id) {
  assetState.program = id;
  localStorage.setItem("vs_vendor", id);
  renderVendors();
  Object.keys(assetState.page).forEach((key) => { assetState.page[key] = 1; });
  route();
}

function showView(name) {
  assetState.view = name;
  document.querySelectorAll(".view").forEach((el) => el.classList.toggle("active", el.id === `view-${name}`));
  document.querySelectorAll(".menu a").forEach((el) => el.classList.toggle("active", el.dataset.view === name));
  $("page-title").textContent = VIEW_TITLE[name] || name;
  const vendor = assetState.programs.find((item) => item.id === assetState.program);
  $("vendor-eyebrow").textContent = vendor ? `厂商 · ${vendor.vendor}` : "厂商";
}

async function loadOverview() {
  const data = await api(`/api/assets/overview?program=${encodeURIComponent(assetState.program)}`);
  const all = await api("/api/assets/overview?program=all");
  const cards = (all.programs || assetState.programs).map((item) => {
    const block = all[item.id] || {};
    const active = item.id === assetState.program ? " active" : "";
    return `
      <button type="button" class="vendor-card${active}" data-vendor="${esc(item.id)}">
        <span class="muted">${esc(item.vendor)}</span>
        <b>${esc(block.hosts || 0)}</b>
        <span class="muted">域名 · HTTP ${esc(block.http || 0)} · 存活 ${esc(block.live || 0)}</span>
      </button>
    `;
  }).join("");
  const o = data.google || data;
  $("view-overview").innerHTML = `
    <div class="vendor-cards">${cards}</div>
    <section class="stats">
      ${kpiCard("域名", o.hosts || data.hosts || 0)}
      ${kpiCard("范围内", o.in_scope || data.in_scope || 0)}
      ${kpiCard("已探测", o.probed || data.probed || 0)}
      ${kpiCard("存活", o.live || data.live || 0)}
      ${kpiCard("HTTP URL", o.http || data.http || 0)}
      ${kpiCard("有架构指纹", o.with_stack || data.with_stack || 0)}
      ${kpiCard("SourceMap", o.sourcemap || data.sourcemap || 0)}
      ${kpiCard("Trailmark", o.trailmark || data.trailmark || 0)}
      ${kpiCard("有 AAAA", o.with_aaaa || data.with_aaaa || 0)}
    </section>
    <section class="analytics">
      ${barBlock("HTTP 状态", data.status || [], "", (v) => String(v))}
      ${barBlock("Web 服务器", data.webserver || [], "", (v) => String(v))}
      ${barBlock("语言", data.language || [], "", (v) => String(v))}
    </section>
  `;
}

function hostRow(item) {
  const arch = [item.language, item.backend, item.frontend].filter(Boolean).join(" / ") || "—";
  const scan = `SM ${item.sourcemap ? "●" : "○"} TM ${item.trailmark ? "●" : "○"}`;
  const addrs = [item.ip, item.aaaa].filter(Boolean).join(" · ");
  return `
    <button type="button" class="hit-head asset-cols" data-host="${esc(item.host)}">
      <span class="col-domain" title="${esc(addrs || item.host)}">${esc(item.host)}${item.aaaa ? ' <span class="tag">AAAA</span>' : ""}</span>
      <span>${statusPill(item.status)}</span>
      <span class="col-type">${esc(item.title || item.webserver || "—")}</span>
      <span class="col-type">${esc(arch)}</span>
      <span class="muted">${esc(scan)}</span>
    </button>
  `;
}

function httpRow(item) {
  const stack = [item.webserver, item.language, item.frontend, item.tech].filter(Boolean).join(" · ") || "—";
  return `
    <div class="hit-head http-cols">
      <span class="col-domain" title="${esc(item.url)}">${esc(item.url)}</span>
      <span>${statusPill(item.status)}</span>
      <span class="col-type">${esc(item.title || "—")}</span>
      <span class="col-type">${esc(stack)}</span>
    </div>
  `;
}

function stackRow(item) {
  return `
    <button type="button" class="hit-head stack-cols" data-host="${esc(item.host)}">
      <span class="col-domain">${esc(item.host)}</span>
      <span class="col-type">${esc([item.language, item.backend].filter(Boolean).join(" / ") || "—")}</span>
      <span class="col-type">${esc(item.frontend || "—")}</span>
      <span class="col-type">${esc([item.webserver, item.oss].filter(Boolean).join(" / ") || "—")}</span>
    </button>
  `;
}

function scanRow(item) {
  return `
    <button type="button" class="hit-head scan-cols" data-host="${esc(item.host)}">
      <span class="col-domain">${esc(item.host)}</span>
      <span>${statusPill(item.status)}</span>
      <span>${flag(item.sourcemap)}</span>
      <span>${flag(item.trailmark)}</span>
    </button>
  `;
}

async function loadTable(view, formId, listId, countId, pagerId, rowFn, path) {
  const params = formQuery(formId, { view });
  const data = await api(`${path}?${params.toString()}`);
  $(countId).textContent = `${data.total || 0} 条`;
  $(listId).innerHTML = (data.items || []).map(rowFn).join("") || '<p class="empty">没有匹配资产</p>';
  $(pagerId).innerHTML = pagerHtml(view, data.total || 0, data.page || 1);
}

async function openHost(host) {
  const data = await api(`/api/assets/host?program=${encodeURIComponent(assetState.program)}&host=${encodeURIComponent(host)}`);
  const h = data.host || {};
  const urls = (data.urls || []).map((item) => `
    <div class="panel">
      <div class="howto-k">${statusPill(item.status)} ${esc(item.url)}</div>
      <p class="plain">${esc(item.title || "")} ${esc(item.webserver || "")} ${esc(item.tech || "")}</p>
    </div>
  `).join("");
  $("host-drawer").hidden = false;
  $("host-drawer").innerHTML = `
    <div class="detail-kicker"><span class="badge">${esc(assetState.program)}</span><button type="button" class="ghost" id="close-drawer">关闭</button></div>
    <h2 class="detail-title">${esc(h.host)}</h2>
    <p class="detail-sub">${esc(h.url || "")}</p>
    <p class="plain">A ${esc(h.ip || "—")}</p>
    <p class="plain">AAAA ${esc(h.aaaa || "—")}</p>
    <p class="plain">语言 ${esc(h.language || "—")} · 后端 ${esc(h.backend || "—")} · 前端 ${esc(h.frontend || "—")}</p>
    <p class="plain">Web ${esc(h.webserver || "—")} · OSS ${esc(h.oss || "—")} · 基础设施 ${esc(h.infra || "—")}</p>
    <p class="plain">SourceMap ${flag(h.sourcemap)} · Trailmark ${flag(h.trailmark)}</p>
    <h3>HTTP 记录</h3>
    ${urls || '<p class="muted">没有 URL 记录</p>'}
  `;
}

async function route() {
  const hash = location.hash || "#/overview";
  if (hash.startsWith("#/f/")) {
    showView("findings");
    if (window.bootFindings) await window.bootFindings();
    return;
  }
  const view = (hash.replace("#/", "").split("?")[0] || "overview");
  const name = VIEW_TITLE[view] ? view : "overview";
  showView(name);
  $("host-drawer").hidden = true;
  if (name === "overview") await loadOverview();
  if (name === "hosts") await loadTable("hosts", "hosts-form", "hosts-list", "hosts-count", "hosts-pager", hostRow, "/api/assets/hosts");
  if (name === "http") await loadTable("http", "http-form", "http-list", "http-count", "http-pager", httpRow, "/api/assets/http");
  if (name === "stack") await loadTable("stack", "stack-form", "stack-list", "stack-count", "stack-pager", stackRow, "/api/assets/stack");
  if (name === "scans") await loadTable("scans", "scans-form", "scans-list", "scans-count", "scans-pager", scanRow, "/api/assets/scans");
  if (name === "findings" && window.bootFindings) await window.bootFindings();
}

async function bootAssets() {
  const meta = await api("/api/programs");
  assetState.programs = meta.programs || [];
  if (!assetState.programs.some((item) => item.id === assetState.program)) {
    assetState.program = "google";
  }
  renderVendors();
  $("index-meta").textContent = `检测 ${meta.findings || 0} · 资产库已连接`;
  await route();
}

$("vendor-list").addEventListener("click", (event) => {
  const btn = event.target.closest("[data-vendor]");
  if (btn) setVendor(btn.dataset.vendor);
});
$("view-overview").addEventListener("click", (event) => {
  const btn = event.target.closest("[data-vendor]");
  if (btn) setVendor(btn.dataset.vendor);
});
["hosts", "http", "stack", "scans"].forEach((view) => {
  const form = $(`${view}-form`);
  if (!form) return;
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    assetState.page[view] = 1;
    route().catch((err) => showError(String(err.message || err)));
  });
  const pager = $(`${view}-pager`);
  pager.addEventListener("click", (event) => {
    const btn = event.target.closest("[data-pager]");
    if (!btn || btn.disabled) return;
    assetState.page[view] = Math.max(1, Number(btn.dataset.page || 1));
    route().catch((err) => showError(String(err.message || err)));
  });
});
document.addEventListener("click", (event) => {
  const hostBtn = event.target.closest("[data-host]");
  if (hostBtn) {
    openHost(hostBtn.dataset.host).catch((err) => showError(String(err.message || err)));
  }
  if (event.target.id === "close-drawer") $("host-drawer").hidden = true;
});
$("refresh-assets").addEventListener("click", async () => {
  $("index-meta").textContent = "正在写入资产库…";
  const data = await fetch("/api/assets/refresh", { method: "POST", credentials: "same-origin" }).then((r) => r.json());
  $("index-meta").textContent = `已刷新 域名 ${data.hosts || 0} · URL ${data.urls || 0}`;
  await route();
});
window.addEventListener("hashchange", () => {
  route().catch((err) => showError(String(err.message || err)));
});
bootAssets().catch((err) => showError(String(err.message || err)));
