const state = { page: 1, pageSize: 20, openId: '' };

const $ = (id) => document.getElementById(id);

function showError(message) {
  const box = $('app-error');
  if (!message) {
    box.hidden = true;
    box.textContent = '';
    return;
  }
  box.hidden = false;
  box.textContent = message;
}

function selectedSeverities() {
  return [...document.querySelectorAll('input[name="severity"]:checked')].map((el) => el.value);
}

function queryString() {
  const params = new URLSearchParams();
  params.set('q', $('q').value.trim());
  params.set('domain', $('domain').value.trim());
  params.set('type', $('type').value);
  params.set('severity', selectedSeverities().join(','));
  if ($('min_score').value !== '') params.set('min_score', $('min_score').value);
  if ($('max_score').value !== '') params.set('max_score', $('max_score').value);
  params.set('status', $('status').value);
  params.set('verification', $('verification').value);
  params.set('sort', $('sort').value);
  params.set('page', String(state.page));
  params.set('page_size', String(state.pageSize));
  return params.toString();
}

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function linkify(url) {
  const text = String(url || '').trim();
  if (!text) return '<span class="muted">未给出</span>';
  if (/^https?:\/\//i.test(text)) {
    return `<a href="${esc(text)}" target="_blank" rel="noopener">${esc(text)}</a>`;
  }
  return esc(text);
}

async function api(path) {
  const response = await fetch(path, { credentials: 'same-origin' });
  if (response.status === 401) {
    location.href = '/login';
    throw new Error('auth');
  }
  if (!response.ok) {
    throw new Error('请求失败 ' + response.status + ' ' + path);
  }
  return response.json();
}

function syncScoreChips() {
  const min = $('min_score').value;
  const max = $('max_score').value;
  document.querySelectorAll('#score-chips .chip').forEach((chip) => {
    const match = String(chip.dataset.min ?? '') === min && String(chip.dataset.max ?? '') === max;
    chip.classList.toggle('active', match);
  });
}

function applyScoreChip(chip) {
  $('min_score').value = chip.dataset.min ?? '';
  $('max_score').value = chip.dataset.max ?? '';
  syncScoreChips();
  state.page = 1;
  loadList();
}

const SEV_LABEL = {
  Critical: '严重',
  High: '高危',
  Medium: '中危',
  Low: '低危',
};

const STATUS_LABEL = {
  ok: '研判完成',
  evidence_insufficient: '证据不足',
  timeout: '超时',
  tool_error: '工具错误',
};

const SCORE_RANGE = {
  '0–49': ['0', '49'],
  '50–69': ['50', '69'],
  '70–84': ['70', '84'],
  '85–100': ['85', '100'],
};

function nval(value) {
  const num = Number(value);
  return Number.isFinite(num) ? num : 0;
}

async function loadFacets() {
  const data = await api('/api/facets');
  const select = $('type');
  const current = select.value;
  select.innerHTML = '<option value="">全部类型</option>' + (data.types || []).map(
    (item) => `<option value="${esc(item.value)}">${esc(item.value)} (${item.n})</option>`
  ).join('');
  select.value = current;
}

function barBlock(title, rows, apply, labelFn) {
  const total = (rows || []).reduce((sum, row) => sum + nval(row.n), 0) || 1;
  const items = (rows || []).map((row) => {
    const count = nval(row.n);
    const pct = Math.round((count * 1000) / total) / 10;
    const label = labelFn ? labelFn(row.value) : (row.value || '未标注');
    return `
      <button type="button" class="bar-row" data-apply="${esc(apply)}" data-value="${esc(row.value || '')}">
        <span class="bar-k" title="${esc(label)}">${esc(clip(label, 28))}</span>
        <span class="bar-track"><span class="bar-fill" style="width:${pct}%"></span></span>
        <span class="bar-n">${count} · ${pct}%</span>
      </button>
    `;
  }).join('');
  return `<div class="chart-card"><h3>${esc(title)}</h3>${items || '<p class="muted">无数据</p>'}</div>`;
}

function kpiCard(label, value, apply, applyValue) {
  const extra = apply ? ` data-apply="${esc(apply)}" data-value="${esc(applyValue || '')}"` : '';
  return `<button type="button" class="stat"${extra}><b>${esc(value)}</b><span class="muted">${esc(label)}</span></button>`;
}

function renderAnalytics(data) {
  const current = data.current || {};
  const overview = data.overview || {};
  const kpis = current.kpis || {};
  const all = overview.kpis || {};
  $('stats').innerHTML = [
    kpiCard('当前条数', nval(kpis.total), '', ''),
    kpiCard('全部索引', nval(all.total), 'reset', 'all'),
    kpiCard('已验证', nval(kpis.verified), 'verification', 'structurally_verified,locally_verified'),
    kpiCard('待复核', nval(kpis.review), 'verification', 'needs_manual_review'),
    kpiCard('误报', nval(kpis.false_positive), 'verification', 'false_positive'),
    kpiCard('High+', nval(kpis.high), 'severity', 'Critical,High'),
    kpiCard('可利用', nval(kpis.exploitable), '', ''),
    kpiCard('域名数', nval(kpis.domains), '', ''),
    kpiCard('平均分', kpis.avg_score ?? 0, '', ''),
  ].join('');
  const insight = $('stats-insight');
  insight.hidden = !data.insight;
  insight.textContent = data.insight || '';
  const box = $('analytics');
  box.hidden = false;
  box.innerHTML = [
    barBlock('危害分布', current.severities, 'severity'),
    barBlock('验证状态', current.verification, 'verification', verifyLabel),
    barBlock('分数段', current.scores, 'score'),
    barBlock('研判状态', current.statuses, 'status', (value) => STATUS_LABEL[value] || value),
    barBlock('漏洞类型 TOP', current.types, 'type'),
    barBlock('域名 TOP', current.domains, 'domain'),
    barBlock('sink 形态', current.sinks, '', (value) => value),
    barBlock('扫描批次', current.runs, '', (value) => value),
  ].join('');
  const refresh = data.refresh || {};
  $('index-meta').textContent = `已索引 ${nval(all.total)} 条 · 源库 ${refresh.sources || '-'} · ${refresh.seconds || 0}s`;
}

async function loadAnalytics() {
  const data = await api('/api/analytics?' + queryString());
  renderAnalytics(data);
}

function applyStatFilter(kind, value) {
  if (kind === 'reset') {
    $('reset').click();
    return;
  }
  if (kind === 'severity') {
    const set = new Set(String(value || '').split(',').filter(Boolean));
    document.querySelectorAll('input[name="severity"]').forEach((el) => {
      el.checked = set.has(el.value);
    });
  } else if (kind === 'verification') {
    $('verification').value = value;
  } else if (kind === 'status') {
    $('status').value = value;
  } else if (kind === 'score') {
    const range = SCORE_RANGE[value] || ['', ''];
    $('min_score').value = range[0];
    $('max_score').value = range[1];
    syncScoreChips();
  } else if (kind === 'type') {
    $('type').value = value;
  } else if (kind === 'domain') {
    $('domain').value = value;
  } else {
    return;
  }
  applyFilters();
}

function renderPager(data) {
  $('pager').innerHTML = [
    `<button type="button" class="page-btn" data-p="${data.page - 1}" ${data.page <= 1 ? 'disabled' : ''}>上一页</button>`,
    `<span class="muted">${data.page} / ${data.pages}</span>`,
    `<button type="button" class="page-btn" data-p="${data.page + 1}" ${data.page >= data.pages ? 'disabled' : ''}>下一页</button>`,
  ].join('');
}

const VERIFY_LABEL = {
  structurally_verified: '结构已验证',
  locally_verified: '本地已验证',
  needs_manual_review: '待人工复核',
  false_positive: '误报',
  skipped: '已跳过',
};

function clip(text, n = 140) {
  const value = String(text || '').replace(/\s+/g, ' ').trim();
  if (!value) return '';
  return value.length > n ? value.slice(0, n - 1) + '…' : value;
}

function verifyLabel(status) {
  return VERIFY_LABEL[status] || status || '未标注';
}

function verifyClass(status) {
  if (status === 'structurally_verified' || status === 'locally_verified') return 'ok';
  if (status === 'needs_manual_review') return 'warn';
  if (status === 'false_positive') return 'bad';
  return '';
}

function isHttp(url) {
  return /^https?:\/\//i.test(String(url || '').trim());
}

function sameText(a, b) {
  return String(a || '').trim() === String(b || '').trim();
}

async function loadList() {
  showError('');
  const data = await api('/api/findings?' + queryString());
  $('result-count').textContent = `${data.total} 条`;
  if (!data.items.length) {
    $('list').innerHTML = '<div class="empty">没有匹配的结果。放宽危害等级、验证状态或分数后再试。</div>';
    $('pager').innerHTML = '';
    return;
  }
  $('list').innerHTML = data.items.map((item) => `
    <article class="hit" data-id="${esc(item.uid)}">
      <div class="hit-head list-cols" role="button" tabindex="0">
        <span class="col-domain" title="${esc(item.domain)}">${esc(item.domain || '未知域名')}</span>
        <span class="col-type" title="${esc(item.vuln_type)}">${esc(item.vuln_type || '未分类')}</span>
        <span class="badge ${esc(item.severity)}">${esc(SEV_LABEL[item.severity] || item.severity || '-')}</span>
        <span class="score">${esc(item.score ?? '-')}</span>
        <span class="pill ${verifyClass(item.verification_status)}">${esc(verifyLabel(item.verification_status || item.analysis_status))}</span>
      </div>
      <div class="hit-body" hidden></div>
    </article>
  `).join('');
  renderPager(data);
  loadAnalytics().catch((err) => showError(String(err.message || err)));
  if (state.openId) {
    const current = document.querySelector(`.hit[data-id="${state.openId}"]`);
    if (current) openDetail(state.openId, false);
  }
}

function bindCopy(root, values) {
  root.querySelectorAll('.js-copy').forEach((btn, index) => {
    btn.addEventListener('click', async (event) => {
      event.preventDefault();
      event.stopPropagation();
      try {
        await navigator.clipboard.writeText(values[index] || '');
        btn.textContent = '已复制';
      } catch (err) {
        btn.textContent = '复制失败';
      }
      setTimeout(() => { btn.textContent = '复制'; }, 1200);
    });
  });
}

function mdInline(text) {
  let html = esc(text);
  html = html.replace(/`([^`]+)`/g, '<code>$1</code>');
  html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  html = html.replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  html = html.replace(/&lt;(https?:[^&\s]+)&gt;/g, '<a href="$1" target="_blank" rel="noopener">$1</a>');
  return html;
}

function mdTable(rows) {
  const cells = (line) => line.replace(/^\|/, '').replace(/\|$/, '').split('|').map((cell) => cell.trim());
  const head = cells(rows[0]);
  const body = rows.slice(2).map(cells);
  return [
    '<table class="md-table"><thead><tr>',
    head.map((cell) => `<th>${mdInline(cell)}</th>`).join(''),
    '</tr></thead><tbody>',
    body.map((row) => `<tr>${row.map((cell) => `<td>${mdInline(cell)}</td>`).join('')}</tr>`).join(''),
    '</tbody></table>',
  ].join('');
}

function renderMarkdown(src) {
  const fences = [];
  let raw = String(src || '').replace(/\r\n/g, '\n');
  raw = raw.replace(/```[\w-]*\n([\s\S]*?)```/g, (_, body) => {
    const token = `@@FENCE${fences.length}@@`;
    fences.push(`<pre class="md-pre"><code>${esc(body.replace(/\n$/, ''))}</code></pre>`);
    return `\n\n${token}\n\n`;
  });
  const html = [];
  for (const chunk of raw.split(/\n{2,}/)) {
    const text = chunk.trim();
    if (!text) continue;
    const fence = text.match(/^@@FENCE(\d+)@@$/);
    if (fence) {
      html.push(fences[Number(fence[1])]);
      continue;
    }
    if (text.startsWith('# ')) {
      html.push(`<h1>${mdInline(text.slice(2))}</h1>`);
      continue;
    }
    if (text.startsWith('## ')) {
      html.push(`<h2>${mdInline(text.slice(3))}</h2>`);
      continue;
    }
    if (text.startsWith('### ')) {
      html.push(`<h3>${mdInline(text.slice(4))}</h3>`);
      continue;
    }
    const rows = text.split('\n');
    if (rows.length >= 2 && rows[0].includes('|') && /^\s*\|?[\s:|-]+$/.test(rows[1])) {
      html.push(mdTable(rows));
      continue;
    }
    if (rows.every((line) => /^\s*[-*]\s+/.test(line) || /^\s*\d+\.\s+/.test(line))) {
      const ordered = /^\s*\d+\./.test(rows[0]);
      const tag = ordered ? 'ol' : 'ul';
      html.push(
        `<${tag}>` +
        rows.map((line) => `<li>${mdInline(line.replace(/^\s*(?:[-*]|\d+\.)\s+/, ''))}</li>`).join('') +
        `</${tag}>`
      );
      continue;
    }
    html.push(`<p>${rows.map(mdInline).join('<br>')}</p>`);
  }
  return html.join('');
}

function detailHtml(item) {
  const markdown = String(item.markdown || '').trim();
  const poc = String(item.poc_display || item.poc || '').trim();
  const visit = String(item.demo_url || item.visit_url || item.entry_url || '').trim();
  const copies = [markdown];
  const pocBtn = poc
    ? '<button type="button" class="copy js-copy">复制 PoC</button>'
    : '';
  if (poc) copies.push(poc);
  const html = `
    <div class="doc-toolbar">
      <button type="button" class="copy js-copy">复制 Markdown</button>
      ${pocBtn}
      <a class="ghost" href="/api/findings/${esc(item.uid)}.md">下载 .md</a>
      ${isHttp(visit) ? `<a class="ghost" href="${esc(visit)}" target="_blank" rel="noopener">打开访问 URL</a>` : ''}
    </div>
    <article class="md-doc">${renderMarkdown(markdown)}</article>
  `;
  return { html, copies };
}

async function openDetail(id, toggle = true) {
  const card = document.querySelector(`.hit[data-id="${id}"]`);
  if (!card) return;
  const body = card.querySelector('.hit-body');
  if (toggle && state.openId === id && !body.hidden) {
    body.hidden = true;
    card.classList.remove('open');
    state.openId = '';
    if (location.hash) history.replaceState(null, '', location.pathname + location.search);
    return;
  }
  document.querySelectorAll('.hit.open').forEach((el) => {
    el.classList.remove('open');
    const panel = el.querySelector('.hit-body');
    if (panel) panel.hidden = true;
  });
  body.hidden = false;
  body.innerHTML = '<p class="muted">加载详情…</p>';
  card.classList.add('open');
  state.openId = id;
  try {
    const data = await api('/api/findings/' + encodeURIComponent(id));
    const rendered = detailHtml(data.item);
    body.innerHTML = rendered.html;
    bindCopy(body, rendered.copies);
    if (location.hash !== '#/f/' + id) {
      history.replaceState(null, '', '#/f/' + id);
    }
    card.scrollIntoView({ block: 'nearest' });
  } catch (err) {
    body.innerHTML = `<p class="error">详情加载失败：${esc(err.message || err)}</p>`;
    showError(String(err.message || err));
  }
}

function applyFilters(event) {
  if (event) event.preventDefault();
  state.page = 1;
  syncScoreChips();
  loadList().catch((err) => showError(String(err.message || err)));
}

$('stats').addEventListener('click', (event) => {
  const target = event.target.closest('[data-apply]');
  if (!target) return;
  applyStatFilter(target.dataset.apply, target.dataset.value);
});
$('analytics').addEventListener('click', (event) => {
  const target = event.target.closest('[data-apply]');
  if (!target || !target.dataset.apply) return;
  applyStatFilter(target.dataset.apply, target.dataset.value);
});
$('list').addEventListener('click', (event) => {
  if (event.target.closest('a, button')) return;
  const head = event.target.closest('.hit-head');
  if (!head) return;
  const id = head.parentElement.dataset.id;
  if (id) openDetail(id);
});
$('list').addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' && event.key !== ' ') return;
  const head = event.target.closest('.hit-head');
  if (!head) return;
  event.preventDefault();
  openDetail(head.parentElement.dataset.id);
});
$('pager').addEventListener('click', (event) => {
  const btn = event.target.closest('.page-btn');
  if (!btn || btn.disabled) return;
  event.preventDefault();
  state.page = Number(btn.dataset.p);
  loadList().catch((err) => showError(String(err.message || err)));
});
$('score-chips').addEventListener('click', (event) => {
  const chip = event.target.closest('.chip');
  if (!chip) return;
  event.preventDefault();
  applyScoreChip(chip);
});
$('filter-form').addEventListener('submit', applyFilters);
$('reset').addEventListener('click', (event) => {
  event.preventDefault();
  $('filter-form').reset();
  $('status').value = 'ok';
  $('verification').value = 'structurally_verified,locally_verified';
  $('sort').value = 'score_desc';
  $('min_score').value = '';
  $('max_score').value = '';
  document.querySelectorAll('input[name="severity"]').forEach((el) => {
    el.checked = ['Critical', 'High', 'Medium'].includes(el.value);
  });
  syncScoreChips();
  state.page = 1;
  loadList().catch((err) => showError(String(err.message || err)));
});
['type', 'status', 'verification', 'sort'].forEach((id) => {
  $(id).addEventListener('change', applyFilters);
});
document.querySelectorAll('input[name="severity"]').forEach((el) => {
  el.addEventListener('change', applyFilters);
});
$('page_size').addEventListener('change', () => {
  state.pageSize = Number($('page_size').value);
  state.page = 1;
  loadList().catch((err) => showError(String(err.message || err)));
});
$('min_score').addEventListener('change', applyFilters);
$('max_score').addEventListener('change', applyFilters);

window.bootFindings = function bootFindings() {
  const match = location.hash.match(/^#\/f\/([a-f0-9]+)$/i);
  if (match) state.openId = match[1];
  return loadFacets()
    .then(() => loadList())
    .catch((err) => showError(String(err.message || err)));
};
