'use strict';

const CYBEREDU_API = 'https://cyberedu-production.up.railway.app/api/ddos-stats';

const state = {
  totalHistory: [],
  blockedHistory: [],
  lastTotal: 0,
  allLogs: []
};

function fmt(n) { return n == null ? '—' : n.toLocaleString('ru-RU'); }
function fmtTime(ts) { return new Date(ts * 1000).toLocaleTimeString('ru-RU'); }
function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
function setBar(id, pct) {
  const el = document.getElementById(id);
  if (el) el.style.width = clamp(pct, 0, 100) + '%';
}

function updateDashboard(data) {
  const dot = document.getElementById('statusDot');
  const lbl = document.getElementById('statusLabel');
  const up  = document.getElementById('uptimeBadge');

  if (data.attack_detected) {
    if (dot) dot.className = 'status-dot alert';
    if (lbl) { lbl.textContent = 'ШАБУЫЛ АНЫҚТАЛДЫ!'; lbl.style.color = 'var(--red)'; }
  } else {
    if (dot) dot.className = 'status-dot online';
    if (lbl) { lbl.textContent = 'ЖҮЙЕ ҚОРҒАЛҒАН'; lbl.style.color = 'var(--green)'; }
  }
  if (up) up.textContent = data.uptime || '00:00:00';

  const banner = document.getElementById('alertBanner');
  if (banner) banner.style.display = data.attack_detected ? 'flex' : 'none';
  const at = document.getElementById('alertText');
  if (at) at.textContent = `⚠ Күдікті белсенділік анықталды! Блокталған IP: ${data.blocked_ips_count || 0}`;

  const T = data.total_requests    || 0;
  const B = data.total_blocked     || 0;
  const S = data.total_suspicious  || 0;
  const I = data.blocked_ips_count || 0;

  const kv = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = fmt(v); };
  kv('kpiTotal', T); kv('kpiBlocked', B); kv('kpiSuspicious', S); kv('kpiBlockedIPs', I);

  const safe = T || 1;
  setBar('barTotal', 80);
  setBar('barBlocked',    (B / safe) * 100);
  setBar('barSuspicious', (S / safe) * 100);
  setBar('barIPs', Math.min(100, I * 10));

  const ipList = document.getElementById('blockedIPList');
  const ipCnt  = document.getElementById('blockedIPCount');
  if (ipCnt) ipCnt.textContent = I;
  if (ipList) {
    if (I === 0) {
      ipList.innerHTML = '<div class="empty-state">Блокталған IP жоқ</div>';
    } else {
      ipList.innerHTML = data.blocked_ips.map(ip => `
        <div class="ip-item">
          <span class="ip-addr">${ip.ip}</span>
          <span class="ip-meta">${ip.total_requests} сұр.</span>
          <span class="ip-timer">⏱ ${ip.remaining_seconds}с</span>
        </div>
      `).join('');
    }
  }

  if (data.config) {
    const rows = document.querySelectorAll('#configTable tr');
    const c = data.config;
    if (rows[0]) rows[0].querySelector('.val').textContent = `${c.window_seconds} с`;
    if (rows[1]) rows[1].querySelector('.val').textContent = `${c.max_requests} / терезе`;
    if (rows[2]) rows[2].querySelector('.val').textContent = `${c.attack_threshold || '-'} / терезе`;
    if (rows[3]) rows[3].querySelector('.val').textContent = `${c.block_duration} с`;
  }

  const evList  = document.getElementById('attackEvents');
  const evCnt   = document.getElementById('eventCount');
  const events  = data.recent_attack_events || [];
  if (evCnt) evCnt.textContent = events.length;
  if (evList) {
    if (events.length === 0) {
      evList.innerHTML = '<div class="empty-state">Шабуылдар анықталмады</div>';
    } else {
      evList.innerHTML = [...events].reverse().map(ev => `
        <div class="event-item ${ev.type === 'BLOCK' ? 'block' : 'suspicious'}">
          <span class="event-time">${fmtTime(ev.time)}</span>
          <span class="event-msg">${ev.message}</span>
          <span class="event-count">${ev.req_count} req</span>
        </div>
      `).join('');
    }
  }

  // All IPs table
  const allIps = data.all_ips || [];
  const logBody = document.getElementById('logBody');
  const logCnt = document.getElementById('logCount');
  if (logCnt) logCnt.textContent = allIps.length;
  if (logBody) {
    if (!allIps.length) {
      logBody.innerHTML = '<tr><td colspan="7" class="empty-state">Сұраныстар жоқ</td></tr>';
    } else {
      logBody.innerHTML = allIps.map(ip => {
        const status = ip.is_blocked
          ? '<span class="tag tag-block">BLOCKED</span>'
          : '<span class="tag tag-ok">OK</span>';
        return `<tr>
          <td>—</td>
          <td style="color:var(--text-mono)">${ip.ip}</td>
          <td><span class="tag tag-normal">—</span></td>
          <td>—</td>
          <td><span style="color:var(--green)">—</span></td>
          <td style="color:var(--text-dim)">${ip.total_requests}</td>
          <td>${status}</td>
        </tr>`;
      }).join('');
    }
  }

  const delta = Math.max(0, T - state.lastTotal);
  state.totalHistory.push(delta);
  state.blockedHistory.push(B > 0 ? Math.min(delta, B) : 0);
  while (state.totalHistory.length   > 20) state.totalHistory.shift();
  while (state.blockedHistory.length > 20) state.blockedHistory.shift();
  drawSparkline();
  state.lastTotal = T;
}

function drawSparkline() {
  const canvas = document.getElementById('sparkCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const W = canvas.offsetWidth || 440, H = 160;
  canvas.width = W; canvas.height = H;
  ctx.clearRect(0, 0, W, H);

  ctx.strokeStyle = 'rgba(30,42,56,.6)'; ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = (H - 20) * (i / 4) + 10;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
  }

  const data = state.totalHistory;
  if (data.length < 2) return;
  const maxVal = Math.max(...data, 1);
  const pts = 20, dx = (W - 20) / (pts - 1);
  const toX = i => 10 + i * dx;
  const toY = v => H - 10 - ((v / maxVal) * (H - 24));

  ctx.beginPath();
  data.forEach((v, i) => {
    const x = toX(i + (pts - data.length));
    i === 0 ? ctx.moveTo(x, toY(v)) : ctx.lineTo(x, toY(v));
  });
  ctx.lineTo(toX(pts - 1), H - 10);
  ctx.lineTo(toX(pts - data.length), H - 10);
  ctx.closePath();
  const g = ctx.createLinearGradient(0, 0, 0, H);
  g.addColorStop(0, 'rgba(56,182,255,.35)');
  g.addColorStop(1, 'rgba(56,182,255,.02)');
  ctx.fillStyle = g; ctx.fill();

  ctx.beginPath(); ctx.strokeStyle = '#38b6ff'; ctx.lineWidth = 2;
  data.forEach((v, i) => {
    const x = toX(i + (pts - data.length));
    i === 0 ? ctx.moveTo(x, toY(v)) : ctx.lineTo(x, toY(v));
  });
  ctx.stroke();

  const bd = state.blockedHistory;
  if (bd.some(v => v > 0)) {
    ctx.beginPath(); ctx.strokeStyle = '#ff3a5c'; ctx.lineWidth = 2; ctx.setLineDash([4, 3]);
    bd.forEach((v, i) => {
      const x = toX(i + (pts - bd.length));
      i === 0 ? ctx.moveTo(x, toY(v)) : ctx.lineTo(x, toY(v));
    });
    ctx.stroke(); ctx.setLineDash([]);
  }

  ctx.fillStyle = 'rgba(90,112,128,.8)';
  ctx.font = '10px Share Tech Mono,monospace';
  ctx.fillText('Сұраныс/тик', 12, 22);
  ctx.fillStyle = '#38b6ff'; ctx.fillText('— барлығы', 120, 22);
  ctx.fillStyle = '#ff3a5c'; ctx.fillText('--- блок.', 210, 22);
}

async function unblockAll(btn) {
  if (btn) btn.classList.add('loading');
  try {
    const res = await fetch('https://cyberedu-production.up.railway.app/api/ddos-unblock', { method: 'DELETE' });
    const data = await res.json();
    const box = document.getElementById('resultBox');
    if (box) box.innerHTML = `<span class="result-ok">✅ ${data.message}</span>`;
    await poll();
  } catch (e) {}
  if (btn) btn.classList.remove('loading');
}

async function testEndpoint(url, btn) {
  const box = document.getElementById('resultBox');
  if (btn) btn.classList.add('loading');
  if (box) box.innerHTML = `<span style="color:var(--text-dim)">⟳ Жіберілуде ${url}…</span>`;
  const t0 = performance.now();
  try {
    const fullUrl = url.startsWith('http') ? url : `https://cyberedu-production.up.railway.app${url}`;
    const res = await fetch(fullUrl);
    const ms = (performance.now() - t0).toFixed(1);
    const data = await res.json();
    if (box) box.innerHTML = `<span class="${res.ok ? 'result-ok' : 'result-error'}">HTTP ${res.status}  (${ms} мс)\n\n${JSON.stringify(data, null, 2)}</span>`;
  } catch (e) {
    if (box) box.innerHTML = `<span class="result-error">Қате: ${e.message}</span>`;
  }
  if (btn) btn.classList.remove('loading');
}

async function floodTest(btn) {
  const box = document.getElementById('resultBox');
  if (btn) { btn.classList.add('loading'); btn.textContent = '⏳ Шабуыл…'; }
  if (box) box.innerHTML = '<span style="color:var(--yellow)">Шабуыл симуляциясы — 30 сұраныс…</span>';
  const r = { ok: 0, blocked: 0, errors: 0 };
  await Promise.all(Array.from({ length: 30 }, () =>
    fetch('https://cyberedu-production.up.railway.app/api/auth/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({email: 'test@test.com', password: 'test'})
    }).then(res => { res.status === 429 ? r.blocked++ : r.ok++; }).catch(() => r.errors++)
  ));
  if (box) box.innerHTML = `<span class="result-warn">Симуляция аяқталды: 30 сұраныс\n\n✅ Өтті:        ${r.ok}\n🚫 Блокталды:   ${r.blocked}\n❌ Қателер:     ${r.errors}</span>`;
  if (btn) { btn.classList.remove('loading'); btn.textContent = '🌊 Шабуыл симуляциясы'; }
}

function clearResult() {
  const e = document.getElementById('resultBox');
  if (e) e.innerHTML = '<span class="result-placeholder">← Тест үшін батырманы басыңыз</span>';
}

async function poll() {
  try {
    const res = await fetch(CYBEREDU_API);
    if (res.ok) updateDashboard(await res.json());
    else {
      const d = document.getElementById('statusDot');
      if (d) d.className = 'status-dot';
    }
  } catch (e) {
    const d = document.getElementById('statusDot');
    if (d) d.className = 'status-dot';
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const tick = () => {
    const e = document.getElementById('footerTime');
    if (e) e.textContent = new Date().toLocaleString('ru-RU');
  };
  tick();
  setInterval(tick, 1000);
  poll();
  setInterval(poll, 2000);
});