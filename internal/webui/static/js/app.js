// Entry point: hash router, save bar, health indicator, status polling.
import { h, replace, toast } from './dom.js';
import { countryDatalist } from './countries.js';
import { state, on, isDirty, loadConfig, refreshStatus, save, discard } from './state.js';
import { api } from './api.js';
import * as statusView from './status.js';
import * as rulesView from './rules.js';
import * as settingsView from './settings.js';
import * as journalView from './journal.js';
import * as checkView from './check.js';

const VIEWS = {
  status: statusView,
  rules: rulesView,
  settings: settingsView,
  journal: journalView,
  check: checkView,
};
const TITLES = { status: 'Статус', rules: 'Правила', settings: 'Настройки', journal: 'Журнал', check: 'Проверка' };
const mounted = new Set();
let current = '';

function mount(name) {
  if (mounted.has(name)) return;
  mounted.add(name);
  VIEWS[name].mount(document.getElementById(`view-${name}`));
}

function route() {
  const [raw, query] = location.hash.slice(1).split('?');
  const name = VIEWS[raw] ? raw : 'status';
  if (current && current !== name && VIEWS[current].hide) VIEWS[current].hide();
  for (const sec of document.querySelectorAll('.view')) sec.hidden = sec.dataset.view !== name;
  for (const a of document.querySelectorAll('.tabs a')) {
    if (a.dataset.tab === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  mount(name);
  current = name;
  document.title = `${TITLES[name]} — netgate`;
  if (VIEWS[name].show) VIEWS[name].show(new URLSearchParams(query || ''));
}

// ---------- save bar ----------

function updateSavebar() {
  const bar = document.getElementById('savebar');
  const dirty = isDirty();
  const errors = state.errors;
  bar.hidden = !dirty && !errors.length;
  document.body.classList.toggle('has-savebar', !bar.hidden);
  bar.classList.toggle('has-errors', errors.length > 0);
  document.getElementById('savebar-title').textContent = errors.length
    ? 'Изменения не сохранены: исправьте ошибки'
    : 'Есть несохранённые изменения';
  replace(document.getElementById('savebar-errors'), errors.map((e) => {
    const target = e.rule >= 0 ? '#rules' : e.field ? '#settings' : '';
    const text = e.rule >= 0 ? `Правило «${e.ruleName}»: ${e.text.charAt(0).toLowerCase()}${e.text.slice(1)}` : e.text;
    return h('li', { title: e.original }, target && location.hash !== target ? h('a', { href: target }, text) : text);
  }));
  document.getElementById('discard-btn').hidden = !dirty;
  document.getElementById('save-btn').hidden = !dirty;
}

async function onSave() {
  const btn = document.getElementById('save-btn');
  btn.disabled = true;
  btn.textContent = 'Сохраняю…';
  const res = await save();
  btn.disabled = false;
  btn.textContent = 'Сохранить';
  if (!res.ok) return;
  refreshStatus();
  if (res.restart.length) {
    toast(`Сохранено. Вступит в силу после перезапуска netgate: ${res.restart.join(', ')}.`, { ms: 8000 });
  } else {
    toast('Сохранено и применено.');
  }
}

// ---------- health ----------

function updateHealth() {
  const el = document.getElementById('health');
  const text = el.querySelector('.health-text');
  const st = state.status;
  let cls = '';
  let msg = 'Подключение…';
  if (state.statusError && state.statusError.status === 401) {
    cls = 'bad';
    msg = 'Нужен вход';
  } else if (state.statusError) {
    cls = 'bad';
    msg = 'Нет связи с netgate';
  } else if (st && st.pause && st.pause.paused) {
    cls = 'warn';
    msg = 'Защита на паузе';
  } else if (st) {
    const list = st.backends || [];
    const failed = list.filter((b) => b.error);
    const active = list.filter((b) => b.active);
    if (failed.length) {
      cls = 'warn';
      msg = `Ошибка перехвата: ${failed.map((b) => b.name).join(', ')}`;
    } else if (active.length) {
      cls = 'ok';
      msg = 'Защита работает';
    } else if (list.length) {
      cls = 'warn';
      msg = 'Перехват не активен';
    } else {
      cls = 'ok';
      msg = 'netgate работает';
    }
  }
  el.className = `health ${cls}`;
  text.textContent = msg;
}

// ---------- pause ----------

const timeFmt = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit' });

function updatePause() {
  const p = (state.status && state.status.pause) || {};
  const bar = document.getElementById('pausebar');
  const btn = document.getElementById('pause-btn');
  bar.hidden = !p.paused;
  btn.hidden = !!p.paused;
  if (p.paused) {
    document.getElementById('pausebar-text').textContent = p.until
      ? `до ${timeFmt.format(new Date(p.until))} — весь трафик проходит без проверки, затем защита включится сама.`
      : '— весь трафик проходит без проверки, пока вы не возобновите защиту.';
  }
}

function setMenu(open) {
  document.getElementById('pause-menu').hidden = !open;
  document.getElementById('pause-btn').setAttribute('aria-expanded', String(open));
}

async function pauseFor(minutes) {
  setMenu(false);
  try {
    await api('POST', '/api/pause', { minutes });
    await refreshStatus();
    toast(minutes ? `Защита на паузе на ${minutes === 60 ? '1 час' : `${minutes} минут`}.` : 'Защита на паузе до возобновления.');
  } catch (err) {
    toast(`Не удалось поставить на паузу: ${err.message}`, { error: true });
  }
}

async function resume() {
  try {
    await api('POST', '/api/resume', {});
    await refreshStatus();
    toast('Защита снова включена.');
  } catch (err) {
    toast(`Не удалось возобновить защиту: ${err.message}`, { error: true });
  }
}

function initPause() {
  const btn = document.getElementById('pause-btn');
  const menu = document.getElementById('pause-menu');
  btn.addEventListener('click', (e) => { e.stopPropagation(); setMenu(menu.hidden); });
  menu.addEventListener('click', (e) => {
    const item = e.target.closest('[data-minutes]');
    if (item) pauseFor(Number(item.dataset.minutes));
  });
  document.addEventListener('click', (e) => { if (!e.target.closest('#pause')) setMenu(false); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') setMenu(false); });
  document.getElementById('resume-btn').addEventListener('click', resume);
  on('status', updatePause);
}

function unauthorized() {
  if (document.getElementById('auth-lost')) return;
  const main = document.getElementById('main');
  main.prepend(h('p', { class: 'notice error view', id: 'auth-lost' },
    'Ключ доступа больше не действует (возможно, netgate перезапущен с новым ключом). Откройте ссылку, которую печатает netgate run или netgate ui.'));
}

// ---------- polling ----------

let pollTimer;
function poll() {
  clearTimeout(pollTimer);
  if (document.hidden) return;
  refreshStatus().finally(() => { pollTimer = setTimeout(poll, 5000); });
}

async function init() {
  document.body.append(countryDatalist('cc-datalist'));
  on('draft', updateSavebar);
  on('config', updateSavebar);
  on('errors', updateSavebar);
  on('status', updateHealth);
  initPause();
  document.getElementById('save-btn').addEventListener('click', onSave);
  document.getElementById('discard-btn').addEventListener('click', () => { discard(); toast('Изменения отменены.'); });
  window.addEventListener('netgate:unauthorized', unauthorized);
  window.addEventListener('hashchange', route);
  window.addEventListener('beforeunload', (e) => { if (isDirty()) e.preventDefault(); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });
  // Pick up edits made to the YAML file while the page was in the background.
  window.addEventListener('focus', () => { if (!isDirty() && state.config) loadConfig().catch(() => {}); });
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 's' && isDirty()) { e.preventDefault(); onSave(); }
  });

  await refreshStatus();
  try {
    await loadConfig();
  } catch (err) {
    toast(`Не удалось загрузить настройки: ${err.message}`, { error: true, ms: 8000 });
  }
  route();
  mount('journal'); // the live stream runs in the background for the tab badge
  pollTimer = setTimeout(poll, 5000);
}

init();
