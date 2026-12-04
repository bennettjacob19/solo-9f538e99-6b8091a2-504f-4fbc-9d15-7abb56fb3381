/* VXLAN ARP drill front-end: poll state, render tables, drive the API. */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
let state = null;

function toast(msg, ok = true) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'show ' + (ok ? 'ok' : 'err');
  setTimeout(() => { el.className = ''; }, 3500);
}

async function api(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
  const data = await res.json();
  if (!data.ok) throw new Error(data.error || '请求失败');
  return data;
}

function fmtTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString('zh-CN', { hour12: false }) +
    '.' + String(d.getMilliseconds()).padStart(3, '0');
}

function populateSelectors() {
  const vnis = Object.keys(state.hosts).map(Number);
  $$('.vni-select').forEach(sel => {
    const cur = sel.value;
    sel.innerHTML = vnis.map(v => `<option value="${v}">${v}</option>`).join('');
    if (cur) sel.value = cur;
  });
  const allIps = new Set();
  Object.values(state.hosts).forEach(entries =>
    Object.keys(entries).forEach(ip => allIps.add(ip)));
  allIps.add(state.audit_host.ip);
  $('#ip-list').innerHTML = [...allIps].map(ip => `<option value="${ip}">`).join('');
  syncRebindIps();
}

function syncRebindIps() {
  $$('.vni-select').forEach(vniSel => {
    const vni = vniSel.value;
    const card = vniSel.closest('form');
    const ipSel = card.querySelector('.ip-select');
    if (!ipSel) return;
    const ips = Object.keys(state.hosts[vni] || {});
    const cur = ipSel.value;
    ipSel.innerHTML = ips.map(ip => `<option value="${ip}">${ip}</option>`).join('');
    if (ips.includes(cur)) ipSel.value = cur;
  });
}

function fillConfig() {
  const form = $('#form-config');
  Object.entries(state.config).forEach(([k, v]) => {
    if (form.elements[k]) form.elements[k].value = v;
  });
}

function renderAuditHost() {
  const h = state.audit_host;
  $('#audit-host-loc').value = `VNI ${h.vni} / ${h.ip}`;
  const macInput = $('#audit-host-mac');
  if (document.activeElement !== macInput) macInput.value = h.mac;
  $('#audit-host-attached').value = String(h.attached);
}

function renderVniCards() {
  $$('.vni-card').forEach(card => {
    const vni = card.dataset.vni;
    const c = state.counters[vni];
    $('.broadcasts', card).textContent = c.broadcasts;
    $('.proxied', card).textContent = c.proxied;
    $('.timeouts', card).textContent = c.timeouts;
    $('.stale', card).textContent = c.stale_discarded;
    $('.audits', card).textContent = c.audits;
    $('.conflicts', card).textContent = c.conflicts;

    const rows = Object.entries(state.tables[vni] || {}).map(([ip, b]) =>
      `<tr><td>${ip}</td><td>${b.mac}</td><td>v${b.version}</td><td>${b.source}</td></tr>`);
    $('.bind-table tbody', card).innerHTML =
      rows.join('') || '<tr><td colspan="4" style="color:var(--muted)">（空表）</td></tr>';

    const probes = Object.entries(state.probes[vni] || {}).map(([ip, p]) =>
      `<tr><td>${ip}</td><td>v${p.version}</td><td>${p.waiters}</td>
       <td>${p.broadcast_sent ? '是' : '否（抑制窗口内）'}</td>
       <td>${p.audit_macs.length ? p.audit_macs.join('<br>') : '—'}</td></tr>`);
    $('.probe-table tbody', card).innerHTML =
      probes.join('') || '<tr><td colspan="5" style="color:var(--muted)">无</td></tr>';
  });
}

function renderAudits() {
  const label = {
    conflict: '冲突（两个不同 MAC）',
    single: '单个 MAC',
    no_reply: '无回包',
  };
  const rows = state.audits.slice().reverse().map(a => `
    <tr>
      <td>${a.audit_id}</td><td>${a.vni}</td><td>${a.ip}</td>
      <td><span class="tag audit-${a.status}">${label[a.status] || a.status}</span></td>
      <td>${a.macs.length ? a.macs.join('<br>') : '—'}</td>
      <td>${a.table_mac_at_start || '—'}</td>
      <td>${a.elapsed_ms}</td><td>${a.timeout_ms}</td>
      <td>${a.shared_probe ? '是' : '否'}</td>
    </tr>`);
  $('#audit-table tbody').innerHTML = rows ||
    '<tr><td colspan="9" style="color:var(--muted)">暂无核查</td></tr>';
}

function renderQueries() {
  const rows = state.queries.slice().reverse().map(q => `
    <tr>
      <td>${q.qid}</td><td>${q.vni}</td><td>${q.ip}</td>
      <td><span class="tag ${q.status}">${q.status === 'timeout' ? '超时' :
        (q.status === 'hit' ? '表命中代答' : '探测后代答')}</span></td>
      <td>${q.mac || '—'}</td>
      <td>${q.version == null ? '—' : 'v' + q.version}</td>
      <td>${q.elapsed_ms}</td><td>${q.timeout_ms}</td>
      <td>${q.shared_probe ? '是' : '否'}</td>
    </tr>`);
  $('#query-table tbody').innerHTML = rows ||
    '<tr><td colspan="9" style="color:var(--muted)">暂无查询</td></tr>';
}

function renderTimeline() {
  const box = $('#timeline');
  const html = state.events.slice().reverse().map(e =>
    `<div class="ev ${e.kind}"><span class="t">${fmtTime(e.ts)}</span><span class="m">${e.message}</span></div>`
  ).join('');
  box.innerHTML = html || '<div style="color:var(--muted)">暂无事件</div>';
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    const data = await res.json();
    const firstLoad = !state;
    state = data.state;
    if (firstLoad) {
      populateSelectors();
      fillConfig();
    }
    renderAuditHost();
    renderVniCards();
    renderAudits();
    renderQueries();
    renderTimeline();
  } catch (err) {
    console.warn(err);
  }
}

$('#form-config').addEventListener('submit', async ev => {
  ev.preventDefault();
  const body = Object.fromEntries(new FormData(ev.target).entries());
  try {
    await api('/api/config', body);
    toast('设置已生效');
    refresh();
  } catch (err) { toast(err.message, false); }
});

$('#form-audit-host').addEventListener('submit', async ev => {
  ev.preventDefault();
  const body = Object.fromEntries(new FormData(ev.target).entries());
  body.attached = body.attached === 'true';
  if (body.reply_delay_ms === '') delete body.reply_delay_ms;
  if (body.mac === '') delete body.mac;
  try {
    const data = await api('/api/audit-host', body);
    const h = data.audit_host;
    toast(`样例主机已更新：MAC ${h.mac}，延迟 ${h.reply_delay_ms}ms，` +
          (h.attached ? '已接入' : '已断开'));
    ev.target.elements.reply_delay_ms.value = '';
    refresh();
  } catch (err) { toast(err.message, false); }
});

$$('.vni-select').forEach(sel =>
  sel.addEventListener('change', syncRebindIps));

$('#form-ad').addEventListener('submit', async ev => {
  ev.preventDefault();
  const body = Object.fromEntries(new FormData(ev.target).entries());
  body.vni = Number(body.vni);
  if (body.mac === '') delete body.mac;
  if (body.version === '') delete body.version;
  try {
    const data = await api('/api/advertise', body);
    const a = data.advertisement;
    toast(`通告已注入：${a.ip} -> ${a.mac}（v${a.version}），约 ${a.delay_ms}ms 后送达`);
    refresh();
  } catch (err) { toast(err.message, false); }
});

$('#form-rebind').addEventListener('submit', async ev => {
  ev.preventDefault();
  const body = Object.fromEntries(new FormData(ev.target).entries());
  body.vni = Number(body.vni);
  body.mac = body.mac.trim();
  try {
    const data = await api('/api/rebind', body);
    const r = data.rebind;
    toast(`改绑已受理：${r.old_mac} → ${r.new_mac}（v${r.version}），通告投递中`);
    ev.target.elements.mac.value = '';
    refresh();
  } catch (err) { toast(err.message, false); }
});

$('#form-query').addEventListener('submit', async ev => {
  ev.preventDefault();
  const body = Object.fromEntries(new FormData(ev.target).entries());
  body.vni = Number(body.vni);
  body.count = Number(body.count || 1);
  if (body.timeout_ms === '') delete body.timeout_ms;
  try {
    const data = await api('/api/query', body);
    const n = data.results.length;
    const timeouts = data.results.filter(r => r.status === 'timeout').length;
    toast(`查询完成：${n} 笔，超时 ${timeouts} 笔`);
    refresh();
  } catch (err) { toast(err.message, false); }
});

$('#form-audit').addEventListener('submit', async ev => {
  ev.preventDefault();
  const body = Object.fromEntries(new FormData(ev.target).entries());
  body.vni = Number(body.vni);
  if (body.timeout_ms === '') delete body.timeout_ms;
  if (body.sample_delay_ms === '') delete body.sample_delay_ms;
  const btn = ev.target.querySelector('button');
  btn.disabled = true;
  btn.textContent = '核查进行中（等待时限结束）…';
  try {
    const data = await api('/api/audit', body);
    const a = data.audit;
    const msg = {
      conflict: `核查完成：发现冲突，MAC = ${a.macs.join(' / ')}`,
      single: `核查完成：仅收到 1 个 MAC ${a.macs[0]}`,
      no_reply: '核查完成：时限内无回包',
    }[a.status];
    toast(msg, a.status !== 'conflict');
    refresh();
  } catch (err) {
    toast(err.message, false);
  } finally {
    btn.disabled = false;
    btn.textContent = '发起核查（阻塞至时限结束）';
  }
});

$('#btn-reset').addEventListener('click', async () => {
  try {
    await api('/api/reset', {});
    toast('演练环境已重置');
    refresh();
  } catch (err) { toast(err.message, false); }
});

refresh();
setInterval(refresh, 1000);
