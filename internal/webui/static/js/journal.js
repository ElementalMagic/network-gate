// Журнал: live decisions over Server-Sent Events, with filters, pause and
// paging back through the daemon's in-memory history.
import { h, replace, clear, fmtTime, fmtDateTime, icon, debounce, plural } from './dom.js';
import { stamp, countryName } from './countries.js';
import { VERDICT, reason } from './text.js';
import { api } from './api.js';
import { state } from './state.js';

const PAGE = 200;
const KEEP = 3000; // events kept in the browser
const SHOW = 600; // rows rendered at once

let root;
let tbody;
let summary;
let liveEl;
let pauseBtn;
let moreBtn;
let moreNote;
let events = []; // newest first
let pending = []; // arrived while paused
let paused = false;
let verdict = 'all';
let query = '';
let visible = false;
let unseenBlocks = 0;
let es = null;
let exhausted = false;
let collecting = true; // until the initial history has loaded
const early = [];
const keys = new Set();
const open = new Set();

const keyOf = (e) => `${e.time}|${e.verdict}|${e.host}|${e.port}|${e.client || ''}|${e.process_chain || ''}|${e.count || 0}`;

export function mount(el) {
  root = el;
  build();
  start();
}

export function show() {
  visible = true;
  unseenBlocks = 0;
  badge();
}

export function hide() {
  visible = false;
}

function badge() {
  const tab = document.querySelector('.tabs a[data-tab="journal"]');
  if (!tab) return;
  let b = tab.querySelector('.count');
  if (!unseenBlocks) { if (b) b.remove(); return; }
  if (!b) { b = h('span', { class: 'count' }); tab.append(b); }
  b.textContent = unseenBlocks > 99 ? '99+' : String(unseenBlocks);
  b.title = `${unseenBlocks} ${plural(unseenBlocks, 'новая блокировка', 'новые блокировки', 'новых блокировок')}`;
}

function matches(e) {
  if (verdict !== 'all' && e.verdict !== verdict) return false;
  if (!query) return true;
  const hay = [e.host, `${e.host}:${e.port}`, e.process_chain, e.process, e.process_path, e.rule, e.reason, reason(e.reason),
    e.dest_ip, e.visible_ip, e.visible_country, e.interface, e.source_country, e.client, e.backend]
    .filter(Boolean).join(' ').toLowerCase();
  return query.split(/\s+/).every((q) => hay.includes(q));
}

function visibleCell(e) {
  const allowed = e.allowed_countries && e.allowed_countries.length ? e.allowed_countries : null;
  if (e.visible_country) {
    return [stamp(e.visible_country, allowed), e.interface ? h('span', { class: 'muted' }, ` ${e.interface}`) : null,
      e.visible_country_alt ? h('span', { class: 'disagree', title: `Сервис определения IP считает, что это ${countryName(e.visible_country_alt)}` }, `IP: ${e.visible_country_alt}`) : null];
  }
  if (e.source_country) {
    return [h('span', { class: 'muted' }, 'реальная '), stamp(e.source_country, allowed)];
  }
  return null;
}

function row(e) {
  const tr = h('tr', { class: `ev${open.has(keyOf(e)) ? ' open' : ''}`, tabindex: 0, 'aria-expanded': open.has(keyOf(e)) ? 'true' : 'false' },
    h('td', { class: 't', title: fmtDateTime(e.time), 'data-label': 'Время' }, fmtTime(e.time)),
    h('td', { class: 'v', 'data-label': 'Решение' }, h('span', { class: `badge ${e.verdict}` }, VERDICT[e.verdict] || e.verdict)),
    h('td', { class: 'host', 'data-label': 'Адрес' }, `${e.host}:${e.port}`),
    h('td', { class: 'proc', 'data-label': 'Программа', title: [e.process_path, e.pid ? `PID ${e.pid}` : ''].filter(Boolean).join(', ') || null },
      e.process_chain || e.process || ''),
    h('td', { 'data-label': 'Правило' }, e.rule || ''),
    h('td', { class: 'nowrap', 'data-label': 'Видят из' }, visibleCell(e)),
    h('td', { class: 'reason', 'data-label': 'Причина', title: e.reason }, reason(e.reason)),
    h('td', { class: 'n', 'data-label': 'Повторов' }, e.count > 1 ? `×${e.count}` : ''));
  tr.ev = e;
  return tr;
}

function detail(e) {
  const item = (label, value) => (value || value === 0 ? h('div', null, h('dt', null, label), h('dd', null, String(value))) : null);
  return h('tr', { class: 'detail' }, h('td', { colspan: 8 },
    h('dl', null,
      item('Время', fmtDateTime(e.time)),
      item('Протокол', [e.backend, e.proto, e.transport].filter(Boolean).join(' / ')),
      item('Клиент', e.client),
      item('Адрес назначения', e.dest_ip),
      item('Сервер находится в', e.dest_country ? `${e.dest_country} (${countryName(e.dest_country)})` : ''),
      item('Действие', e.action),
      item('Разрешённые страны', (e.allowed_countries || []).join(', ')),
      item('Видимый IP', e.visible_ip ? `${e.visible_ip} через ${e.interface || '?'}` : ''),
      item('Видимая страна', e.visible_country ? `${e.visible_country}${e.visible_country_alt ? `, по сервису IP: ${e.visible_country_alt}` : ''}` : ''),
      item('Реальный IP', e.source_ip ? `${e.source_ip} через ${e.source_interface || '?'}` : ''),
      item('Реальная страна', e.source_country),
      item('Процесс', e.process_path || e.process),
      item('PID', e.pid),
      item('Цепочка', e.process_chain),
      item('Причина (исходная)', e.reason),
      item('Решение за', e.decision_ms != null ? `${e.decision_ms} мс` : '')),
    h('p', null, h('a', { href: `#check?q=${encodeURIComponent(`${e.host}:${e.port}`)}` }, 'Проверить этот адрес сейчас'))));
}

function toggleRow(tr) {
  const e = tr.ev;
  const k = keyOf(e);
  if (open.has(k)) {
    open.delete(k);
    tr.classList.remove('open');
    tr.setAttribute('aria-expanded', 'false');
    if (tr.nextSibling && tr.nextSibling.classList.contains('detail')) tr.nextSibling.remove();
  } else {
    open.add(k);
    tr.classList.add('open');
    tr.setAttribute('aria-expanded', 'true');
    tr.after(detail(e));
  }
}

function renderAll() {
  clear(tbody);
  let shown = 0;
  let total = 0;
  for (const e of events) {
    if (!matches(e)) continue;
    total++;
    if (shown >= SHOW) continue;
    shown++;
    tbody.append(row(e));
    if (open.has(keyOf(e))) tbody.append(detail(e));
  }
  renderSummary(shown, total);
}

function renderSummary(shown, total) {
  const filtered = verdict !== 'all' || query;
  let text = total
    ? `${total} ${plural(total, 'событие', 'события', 'событий')}${filtered ? ' по фильтру' : ''}`
    : filtered ? 'Нет событий по фильтру' : 'Событий пока нет: блокировки и соединения по правилам появятся здесь сразу.';
  if (shown < total) text += `, показаны последние ${shown}`;
  summary.textContent = text;
}

function countShown() {
  let shown = 0;
  let total = 0;
  for (const e of events) if (matches(e)) { total++; if (total <= SHOW) shown++; }
  return [shown, total];
}

// Prepends fresh events without rebuilding the table.
function prepend(list) {
  const fresh = list.filter(matches);
  for (let i = fresh.length - 1; i >= 0; i--) {
    const tr = row(fresh[i]);
    if (!matchMedia('(prefers-reduced-motion: reduce)').matches) tr.classList.add('fresh');
    tbody.prepend(tr);
  }
  const rows = tbody.querySelectorAll('tr.ev');
  for (let i = SHOW; i < rows.length; i++) {
    const next = rows[i].nextSibling;
    if (next && next.classList && next.classList.contains('detail')) next.remove();
    rows[i].remove();
  }
  renderSummary(...countShown());
}

function add(list) {
  const fresh = list.filter((e) => !keys.has(keyOf(e)));
  if (!fresh.length) return;
  for (const e of fresh) keys.add(keyOf(e));
  events = [...fresh, ...events];
  if (events.length > KEEP) {
    for (const e of events.slice(KEEP)) keys.delete(keyOf(e));
    events.length = KEEP;
  }
  prepend(fresh);
}

function onEvent(e) {
  if (collecting) { early.push(e); return; }
  if (!visible && e.verdict === 'block') { unseenBlocks++; badge(); }
  if (paused) {
    pending.unshift(e);
    updatePause();
    return;
  }
  add([e]);
}

function setLive(mode, text) {
  liveEl.className = `live ${mode}`;
  liveEl.lastChild.textContent = text;
}

function updatePause() {
  replace(pauseBtn, icon(paused ? 'play' : 'pause'),
    paused ? (pending.length ? `Продолжить (${pending.length} ${plural(pending.length, 'новое', 'новых', 'новых')})` : 'Продолжить') : 'Пауза');
  pauseBtn.setAttribute('aria-pressed', String(paused));
  if (paused) setLive('paused', 'на паузе');
  else if (es && es.readyState === EventSource.OPEN) setLive('on', 'в реальном времени');
}

function connect() {
  if (es) es.close();
  es = new EventSource('/api/events/stream');
  es.onopen = () => { if (!paused) setLive('on', 'в реальном времени'); };
  es.onmessage = (m) => {
    try { onEvent(JSON.parse(m.data)); } catch (err) { console.error(err); }
  };
  es.onerror = () => {
    if (es.readyState === EventSource.CLOSED) {
      setLive('off', 'нет связи, повтор через 5 с');
      setTimeout(connect, 5000);
    } else {
      setLive('off', 'переподключение…');
    }
  };
}

async function start() {
  // Subscribe first so nothing written during the history fetch is lost;
  // events that arrive meanwhile are held back and de-duplicated by key.
  connect();
  try {
    const history = await api('GET', `/api/events?limit=${PAGE}`);
    for (const e of history) keys.add(keyOf(e));
    events = history;
    exhausted = history.length < PAGE;
    renderAll();
  } catch (err) {
    summary.textContent = `Не удалось загрузить журнал: ${err.message}`;
  }
  collecting = false;
  add(early.reverse());
  early.length = 0;
  updateMore();
}

async function loadMore() {
  if (!events.length) return;
  moreBtn.disabled = true;
  try {
    const before = events[events.length - 1].time;
    const older = await api('GET', `/api/events?limit=${PAGE}&before=${encodeURIComponent(before)}`);
    const fresh = older.filter((e) => !keys.has(keyOf(e)));
    for (const e of fresh) keys.add(keyOf(e));
    events = events.concat(fresh);
    exhausted = older.length < PAGE;
    renderAll();
  } catch (err) {
    moreNote.textContent = `Не удалось загрузить: ${err.message}`;
  } finally {
    moreBtn.disabled = false;
    updateMore();
  }
}

function updateMore() {
  moreBtn.hidden = exhausted || !events.length;
  const file = state.config && state.config.log && state.config.log.file;
  moreNote.textContent = exhausted && events.length
    ? `Это все события в памяти netgate. Полный журнал — в файле ${file || 'logs/events.jsonl'}.`
    : '';
}

function build() {
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Решение' },
    [['all', 'Все'], ['block', 'Блокировки'], ['allow', 'Пропущенные'], ['error', 'Ошибки']].map(([v, t]) =>
      h('button', {
        type: 'button', 'aria-pressed': String(v === verdict), dataset: { v },
        onclick: (e) => {
          verdict = v;
          seg.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.v === v)));
          renderAll();
          e.currentTarget.focus();
        },
      }, t)));
  const search = h('input', { type: 'search', class: 'search', placeholder: 'Поиск: домен, программа, правило, IP', 'aria-label': 'Поиск по журналу' });
  search.addEventListener('input', debounce(() => { query = search.value.trim().toLowerCase(); renderAll(); }, 150));

  pauseBtn = h('button', {
    type: 'button', class: 'btn', 'aria-pressed': 'false',
    onclick: () => {
      paused = !paused;
      if (!paused && pending.length) { const p = pending; pending = []; add(p); }
      updatePause();
    },
  });
  liveEl = h('span', { class: 'live' }, h('span', { class: 'dot' }), h('span', null, 'подключение…'));
  summary = h('p', { class: 'muted small', 'aria-live': 'polite' }, 'Загрузка…');
  tbody = h('tbody');
  tbody.addEventListener('click', (e) => {
    if (e.target.closest('a')) return;
    const tr = e.target.closest('tr.ev');
    if (tr) toggleRow(tr);
  });
  tbody.addEventListener('keydown', (e) => {
    const tr = e.target.closest('tr.ev');
    if (tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); toggleRow(tr); }
  });
  moreBtn = h('button', { type: 'button', class: 'btn', onclick: loadMore }, 'Загрузить ещё');
  moreNote = h('span', { class: 'muted small' });

  replace(root,
    h('div', { class: 'view-head' },
      h('div', null,
        h('h1', null, 'Журнал'),
        h('p', { class: 'lede' }, 'Решения netgate по соединениям. Нажмите на строку, чтобы увидеть подробности.'))),
    h('div', { class: 'toolbar' }, seg, search, h('span', { class: 'spacer' }), liveEl, pauseBtn),
    summary,
    h('div', { class: 'panel' },
      h('div', { class: 'panel-scroll' },
        h('table', { class: 'table journal' },
          h('thead', null, h('tr', null,
            h('th', null, 'Время'), h('th', null, 'Решение'), h('th', null, 'Адрес'), h('th', null, 'Программа'),
            h('th', null, 'Правило'), h('th', null, 'Видят из'), h('th', null, 'Причина'), h('th', { class: 'n' }, 'Повт.'))),
          tbody)),
      h('div', { class: 'loadmore' }, moreBtn, moreNote)));
  updatePause();
  setLive('', 'подключение…');
}
