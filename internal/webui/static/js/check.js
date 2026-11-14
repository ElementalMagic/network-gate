// Проверка: dry-run a destination through the policy engine (nothing is
// recorded), plus a look into the learned domain → IP map.
import { h, replace, debounce } from './dom.js';
import { stamp, country, countryName } from './countries.js';
import { ACTION, CHECK, reason } from './text.js';
import { api } from './api.js';
import { state } from './state.js';

let root;
let input;
let button;
let result;
let dnsInput;
let dnsBody;

export function mount(el) {
  root = el;
  build();
  loadDNS('');
}

export function show(params) {
  const q = params && params.get('q');
  if (q) {
    input.value = q;
    run();
  } else {
    input.focus();
  }
}

// Accepts "host", "host:port", "[v6]:port" or a pasted URL.
function parseTarget(text) {
  const t = text.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) {
    try {
      const u = new URL(t);
      const port = Number(u.port) || (u.protocol === 'http:' ? 80 : 443);
      return { host: u.hostname.replace(/^\[|\]$/g, ''), port };
    } catch { /* fall through: let the server explain */ }
  }
  return { host: t, port: 0 };
}

async function run() {
  const target = parseTarget(input.value);
  if (!target.host) {
    input.setAttribute('aria-invalid', 'true');
    replace(result, h('p', { class: 'notice error' }, 'Введите домен или IP-адрес, например chatgpt.com или 203.0.113.7:8443.'));
    input.focus();
    return;
  }
  input.removeAttribute('aria-invalid');
  button.disabled = true;
  replace(result, h('p', { class: 'muted' }, 'Проверяю: определяю адреса и откуда их увидит сервер…'));
  try {
    const res = await api('POST', '/api/check', target);
    replace(result, verdictView(res));
    loadDNS(dnsInput.value);
  } catch (err) {
    replace(result, h('p', { class: 'notice error' }, `Проверка не удалась: ${err.message}`));
  } finally {
    button.disabled = false;
  }
}

function infoCell(info, allowed) {
  if (!info) return h('span', { class: 'muted' }, '—');
  return h('span', null,
    stamp(info.country, allowed), ' ',
    h('span', { class: 'mono' }, info.public_ip || '?'),
    h('span', { class: 'muted' }, ` через ${info.interface || '?'}`),
    info.provider_country && info.db_country && info.provider_country !== info.db_country
      ? h('span', { class: 'disagree', title: `Сервис определения IP: ${countryName(info.provider_country)}; офлайн-база: ${countryName(info.db_country)}` },
          info.country === info.provider_country ? `база: ${info.db_country}` : `сервис: ${info.provider_country}`)
      : null);
}

function verdictView(res) {
  const ev = res.event || {};
  const kind = ev.verdict === 'error' ? 'error' : res.allow ? 'allow' : 'block';
  const title = { allow: 'Будет пропущено', block: 'Будет заблокировано', error: 'Не удалось проверить' }[kind];
  const allowed = ev.allowed_countries && ev.allowed_countries.length ? ev.allowed_countries : null;
  const def = state.config ? state.config.default_action : '';
  const checks = res.checks || [];

  let ruleText;
  if (ev.rule) {
    const rule = state.config && state.config.rules.find((r) => r.name === ev.rule);
    ruleText = [h('a', { href: '#rules' }, ev.rule),
      rule && rule.action === 'check' ? ` — проверяет ${CHECK[rule.check] || rule.check}` : ''];
  } else {
    ruleText = h('span', { class: 'muted' },
      ev.action === 'allow' && def !== 'allow'
        ? 'не совпало ни одно правило; адрес в локальной сети — проверка страны не нужна'
        : `не совпало ни одно правило — действует настройка «Адреса вне правил» (${def || ev.action})`);
  }

  return h('div', { class: 'panel verdict' },
    h('div', { class: 'verdict-line' },
      h('span', { class: `verdict-mark ${kind}` }, title),
      h('span', { class: 'target' }, `${ev.host}:${ev.port}`)),
    h('dl', null,
      h('dt', null, 'Правило'), h('dd', null, ruleText),
      h('dt', null, 'Действие'), h('dd', null, ACTION[ev.action] || ev.action || '—'),
      allowed ? [h('dt', null, 'Разрешены'), h('dd', null, h('span', { class: 'country-list' }, allowed.map((c) => country(c, allowed))))] : null,
      ev.dest_country ? [h('dt', null, 'Сервер находится в'), h('dd', null, country(ev.dest_country))] : null,
      h('dt', null, 'Причина'), h('dd', { title: res.reason }, reason(res.reason) || '—'),
      !checks.length && res.targets && res.targets.length
        ? [h('dt', null, 'Адреса'), h('dd', { class: 'mono' }, res.targets.join(', '))]
        : null),
    checks.length
      ? h('div', { class: 'panel-scroll' }, h('table', { class: 'table' },
        h('thead', null, h('tr', null,
          h('th', null, 'Адрес'), h('th', null, 'Итог'), h('th', null, 'Видимая страна'), h('th', null, 'Реальная страна'), h('th', null, 'Пояснение'))),
        h('tbody', null, checks.map((c) => h('tr', null,
          h('td', { class: 'mono' }, c.ip),
          h('td', null, h('span', { class: `badge ${c.pass ? 'allow' : 'block'}` }, c.pass ? 'пропуск' : 'блок')),
          h('td', { class: 'nowrap' }, infoCell(c.visible, allowed)),
          h('td', { class: 'nowrap' }, infoCell(c.source, null)),
          h('td', { class: 'small', title: c.reason }, reason(c.reason)))))))
      : null,
    h('p', { class: 'muted small' }, 'Проверка ничего не записывает в журнал и не открывает соединение с сервером; внешний IP интерфейса может быть запрошен у сервиса определения IP.'));
}

async function loadDNS(q) {
  try {
    const res = await api('GET', `/api/dns?q=${encodeURIComponent(q.trim())}`);
    const items = res.items || [];
    replace(dnsBody,
      items.length
        ? h('div', { class: 'panel-scroll' }, h('table', { class: 'table' },
          h('thead', null, h('tr', null, h('th', null, 'Домен'), h('th', null, 'Адреса'))),
          h('tbody', null, items.map((it) => h('tr', null,
            h('td', { class: 'mono' }, it.domain),
            h('td', { class: 'mono' }, (it.ips || []).join(', ')))))))
        : h('p', { class: 'empty' }, q.trim() ? 'Ничего не найдено.' : 'Пока пусто: адреса появляются, когда netgate разрешает домены.'),
      res.total > items.length ? h('p', { class: 'empty small' }, `Показаны ${items.length} из ${res.total}. Уточните поиск.`) : null);
  } catch (err) {
    replace(dnsBody, h('p', { class: 'empty' }, `Не удалось загрузить: ${err.message}`));
  }
}

function build() {
  input = h('input', {
    type: 'text', id: 'check-host', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off',
    placeholder: 'chatgpt.com, 203.0.113.7:8443 или ссылка', 'aria-label': 'Адрес для проверки',
  });
  button = h('button', { type: 'submit', class: 'btn primary' }, 'Проверить');
  const form = h('form', { class: 'check-form' }, input, button);
  form.addEventListener('submit', (e) => { e.preventDefault(); run(); });
  result = h('div', { 'aria-live': 'polite' });

  dnsInput = h('input', { type: 'search', placeholder: 'Часть домена или IP', 'aria-label': 'Поиск по известным адресам' });
  dnsInput.addEventListener('input', debounce(() => loadDNS(dnsInput.value), 250));
  dnsBody = h('div');

  replace(root,
    h('div', { class: 'view-head' },
      h('div', null,
        h('h1', null, 'Проверка'),
        h('p', { class: 'lede' }, 'Что netgate сделает с соединением к этому адресу прямо сейчас: какое правило сработает и откуда сервер вас увидит. Порт по умолчанию — 443.'))),
    form,
    result,
    h('section', { class: 'panel' },
      h('div', { class: 'panel-head' }, h('h2', null, 'Известные адреса доменов'),
        h('span', { class: 'muted' }, 'Какие IP netgate связал с доменами. Помогает понять, почему соединение по IP попало под правило.')),
      h('div', { class: 'dns-form' }, dnsInput),
      dnsBody));
}
