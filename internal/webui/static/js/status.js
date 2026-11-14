// Статус: real location, what servers see through each interface, backends.
import { h, replace, relTime, fmtDateTime, plural } from './dom.js';
import { country, countryName, stamp } from './countries.js';
import { BACKEND, DEFAULT_ACTION } from './text.js';
import { state, on } from './state.js';

let root;

export function mount(el) {
  root = el;
  on('status', render);
  render();
}

function providerHost(url) {
  try { return new URL(url).host; } catch { return url || ''; }
}

const isCloudflare = (url) => /(^|\.)cloudflare\.com$/.test(providerHost(url));

function sourceLabel(info) {
  if (info.country_source === 'location') return `местоположение сервера (дата-центр Cloudflare ${info.colo || '?'})`;
  if (info.country_source === 'mmdb') return 'офлайн-база';
  if (info.country_source === 'provider') return isCloudflare(info.provider) ? 'Cloudflare' : 'сервис определения IP';
  return info.country_source || '—';
}

// Names of the geolocation sources in egress.Info.opinions.
const OPINION = {
  'cloudflare.com': 'Cloudflare', mmdb: 'офлайн-база', 'ifconfig.co': 'MaxMind', '2ip.io': '2ip.io',
  'ipinfo.io': 'ipinfo.io', 'ip.sb': 'ip.sb',
};

// opinions lists what every geolocation source says, so a disagreement
// (common for VPN addresses) is visible at a glance.
function opinions(info) {
  const list = (info.opinions || []).filter((o) => o.source !== 'colo');
  if (list.length < 2 && info.country_source !== 'location') return null;
  return h('div', { class: 'muted small' },
    list.map((o, i) => [i ? ' · ' : '', h('span', { title: countryName(o.country) }, `${OPINION[o.source] || o.source} ${o.country}`)]));
}

const GEO_PREFER = { location: 'местоположению сервера', cloudflare: 'Cloudflare', mmdb: 'офлайн-базе' };

const family = (f) => (f === 6 ? 'IPv6' : f === 4 ? 'IPv4' : '');

function disagreement(info) {
  const cf = info.provider_country;
  if (info.country_source === 'location' && cf && cf !== info.country && isCloudflare(info.provider)) {
    return h('span', {
      class: 'disagree',
      title: `Сервер находится в стране ${countryName(info.country)}: до него ближе всего дата-центр Cloudflare ${info.colo}, и это подтверждают другие базы. Но в базе самого Cloudflare адрес записан как ${countryName(cf)}: так его видят ChatGPT, OpenAI, Claude и другие сайты за Cloudflare. Если важно именно это, в настройках выберите «Страна определяется по: Cloudflare».`,
    }, `Cloudflare: ${cf}`);
  }
  const svc = info.provider_country, db = info.db_country;
  if (!svc || !db || svc === db) return null;
  return h('span', {
    class: 'disagree',
    title: `Сервис определения IP (${providerHost(info.provider)}): ${countryName(svc)}; офлайн-база: ${countryName(db)}. Для проверки используется ${countryName(info.country)}. Базы геолокации расходятся — включите строгую геолокацию в настройках, если нужно, чтобы обе страны были разрешены.`,
  }, info.country === svc ? `база: ${db}` : `сервис: ${svc}`);
}

function locator(st) {
  const src = st.source;
  const real = h('div', null,
    h('div', { class: 'label' }, 'Реальное местоположение'),
    src
      ? [
        h('div', { class: 'readout' }, stamp(src.country, null, { big: true }), h('span', { class: 'name' }, countryName(src.country)), disagreement(src)),
        h('dl', null,
          h('dt', null, 'Внешний IP'), h('dd', { class: 'mono' }, src.public_ip || '—'),
          h('dt', null, 'Интерфейс'), h('dd', null, h('span', { class: 'mono' }, src.interface || '—'), ' ', family(src.family)),
          h('dt', null, 'Страна по данным'), h('dd', null, sourceLabel(src), opinions(src)),
          h('dt', null, 'Проверено'), h('dd', { title: fmtDateTime(src.checked_at) }, relTime(src.checked_at) || '—')),
      ]
      : [
        h('div', { class: 'readout' }, stamp('', null, { big: true }), h('span', { class: 'name muted' }, 'Ещё не определено')),
        h('p', { class: 'muted small' }, 'netgate определяет внешний IP физического подключения (Wi‑Fi, Ethernet) в обход VPN. Если значение долго не появляется, проверьте подключение к сети.'),
      ]);

  const expected = st.expected_countries || [];
  const target = h('div', null,
    h('div', { class: 'label' }, 'Ресурсы должны видеть вас из'),
    h('div', { class: 'readout' },
      expected.length
        ? h('span', { class: 'country-list' }, expected.map((c) => h('span', { class: 'country' }, stamp(c, expected, { big: true }), h('span', { class: 'name' }, countryName(c)))))
        : h('span', { class: 'name muted' }, 'Страны не заданы')),
    h('dl', null,
      h('dt', null, 'Адреса вне правил'), h('dd', null, DEFAULT_ACTION[st.default_action] || st.default_action),
      h('dt', null, 'Страна не определена'), h('dd', null, st.on_unknown_country === 'allow' ? 'пропускать' : 'блокировать'),
      h('dt', null, 'Страна определяется по'), h('dd', null, GEO_PREFER[st.geo_prefer] || st.geo_prefer || '—'),
      h('dt', null, 'Строгая геолокация'), h('dd', null, st.geo_strict ? 'включена' : 'выключена'),
      h('dt', null, 'Правила'), h('dd', null, h('a', { href: '#rules' }, `${st.rule_count} ${plural(st.rule_count, 'правило', 'правила', 'правил')}`))));

  return h('div', { class: 'panel locator' }, real, target);
}

function interfaces(st) {
  const list = [...(st.interfaces || [])].sort((a, b) =>
    (a.interface || '').localeCompare(b.interface || '') || (a.family || 0) - (b.family || 0));
  const expected = st.expected_countries || [];
  const body = list.length
    ? h('div', { class: 'panel-scroll' }, h('table', { class: 'table' },
      h('thead', null, h('tr', null,
        h('th', null, 'Интерфейс'), h('th', null, 'Локальный адрес'), h('th', null, 'Внешний IP'),
        h('th', null, 'Страна'), h('th', null, 'Страна по данным'), h('th', null, 'Проверено'))),
      h('tbody', null, list.map((i) => h('tr', null,
        i.via
          ? h('td', { title: 'Локальный прокси VPN-приложения («системный прокси»): браузеры отправляют соединения в него, а не напрямую' },
            'прокси ', h('span', { class: 'mono' }, i.via))
          : h('td', null, h('span', { class: 'mono' }, i.interface), ' ', h('span', { class: 'muted small' }, family(i.family))),
        h('td', { class: 'mono' }, i.via ? '—' : i.local_ip || '—'),
        h('td', { class: 'mono' }, i.public_ip || '—'),
        h('td', null, country(i.country, expected), disagreement(i)),
        h('td', { class: 'small' }, sourceLabel(i), opinions(i)),
        h('td', { class: 'small nowrap', title: fmtDateTime(i.checked_at) }, relTime(i.checked_at)))))))
    : h('p', { class: 'empty' }, 'Данных пока нет: внешний IP интерфейса проверяется при первом соединении через него к наблюдаемому адресу.');
  return h('section', { class: 'panel' },
    h('div', { class: 'panel-head' }, h('h2', null, 'Что видят серверы'),
      h('span', { class: 'muted' }, 'Внешний IP и страна для каждого интерфейса и локального прокси, через который шёл трафик. Зелёным отмечены разрешённые страны.')),
    body);
}

const DETAIL_LABELS = {
  listen: 'адрес', anchor: 'якорь pf', last_sync: 'синхронизация', pflog: 'журнал блокировок',
  flows_decided: 'решений', flows_allowed: 'пропущено', flows_blocked: 'заблокировано',
  flows_tracked: 'потоков сейчас', rechecks: 'перепроверок', flows_cut: 'оборвано соединений',
  dns_answers: 'DNS-ответов', queue_drops: 'потерь очереди', send_errors: 'ошибок отправки',
  driver_version: 'драйвер', local_proxies: 'локальные прокси', proxied_decided: 'решений по соединениям через прокси',
  proxied_blocked: 'заблокировано через прокси', proxied_reset: 'сброшено старых соединений через прокси',
  proxied_tracked: 'соединений через прокси сейчас', local_proxy_error: 'ошибка перехвата прокси',
};

// detailView turns a backend's free-form status detail into readable lines:
// rule summaries and interfaces first, short values as "label: value", and
// everything bulky (ruleset text, sniffed interfaces) folded away.
function detailView(detail) {
  const lines = [];
  const facts = [];
  const extra = {};
  for (const [k, v] of Object.entries(detail)) {
    if (v === null || v === '' || (k === 'dry_run' && v === false)) continue;
    if (k === 'rules' && Array.isArray(v)) {
      v.forEach((r) => r && r.summary && lines.push(h('div', null, r.summary)));
    } else if (k === 'interfaces' && Array.isArray(v)) {
      lines.push(h('div', null, 'Интерфейсы: ' + v.map((i) => `${i.name} IPv${i.family} ${i.country || '??'}`).join(', ')));
    } else if (typeof v === 'object' || (typeof v === 'string' && (v.length > 80 || v.includes('\n')))) {
      extra[k] = v;
    } else if (k === 'last_sync') {
      facts.push(`${DETAIL_LABELS[k]}: ${relTime(v)}`);
    } else {
      facts.push(`${DETAIL_LABELS[k] || k}: ${v}`);
    }
  }
  const more = Object.keys(extra).length
    ? h('details', null, h('summary', null, 'Подробности'),
      h('pre', null, Object.entries(extra)
        .map(([k, v]) => `${k}:\n${typeof v === 'string' ? v : JSON.stringify(v, null, 2)}`).join('\n\n')))
    : null;
  return h('div', { class: 'detail' }, lines, facts.length ? h('div', { class: 'mono' }, facts.join(' · ')) : null, more);
}

function backends(st) {
  const list = st.backends || [];
  return h('section', { class: 'panel' },
    h('div', { class: 'panel-head' }, h('h2', null, 'Перехват соединений')),
    list.length
      ? h('ul', { class: 'backends' }, list.map((b) => {
        const cls = b.error ? 'err' : b.active ? 'on' : '';
        return h('li', { class: cls },
          h('span', { class: 'dot' }),
          h('span', { class: 'name' }, BACKEND[b.name] || b.name),
          h('span', { class: 'state' }, b.error ? `ошибка: ${b.error}` : b.active ? 'работает' : 'не активен'),
          b.detail && Object.keys(b.detail).length ? detailView(b.detail) : null);
      }))
      : h('p', { class: 'empty' }, 'Нет запущенных механизмов перехвата.'));
}

function render() {
  if (!root) return;
  const st = state.status;
  if (!st) {
    replace(root, h('div', { class: 'view-head' }, h('h1', null, 'Статус')),
      state.statusError
        ? h('p', { class: 'notice error' }, `Не удалось получить статус: ${state.statusError.message}`)
        : h('p', { class: 'muted' }, 'Загрузка…'));
    return;
  }
  replace(root,
    h('div', { class: 'view-head' },
      h('div', null, h('h1', null, 'Статус'),
        h('p', { class: 'lede' }, 'Откуда вас видят серверы прямо сейчас. Данные обновляются каждые 5 секунд.'))),
    state.statusError ? h('p', { class: 'notice error' }, `Нет связи с netgate: ${state.statusError.message}. Показаны последние полученные данные.`) : null,
    locator(st),
    interfaces(st),
    backends(st),
    h('p', { class: 'muted small' },
      `netgate ${st.version || ''}`.trim(), h('br'),
      'Файл настроек: ', h('span', { class: 'mono path' }, st.config_path || '—')));
}
