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

function sourceLabel(info) {
  if (info.country_source === 'mmdb') return 'офлайн-база';
  if (info.country_source === 'provider') return 'сервис определения IP';
  return info.country_source || '—';
}

function providerHost(url) {
  try { return new URL(url).host; } catch { return url || ''; }
}

const family = (f) => (f === 6 ? 'IPv6' : f === 4 ? 'IPv4' : '');

function disagreement(info) {
  if (!info.provider_country || info.provider_country === info.country) return null;
  return h('span', {
    class: 'disagree',
    title: `Офлайн-база: ${countryName(info.country)}; сервис определения IP (${providerHost(info.provider)}): ${countryName(info.provider_country)}. Базы геолокации расходятся — включите строгую геолокацию в настройках, если нужно, чтобы обе страны были разрешены.`,
  }, `сервис IP: ${info.provider_country}`);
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
          h('dt', null, 'Страна по данным'), h('dd', null, sourceLabel(src)),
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
        h('td', null, h('span', { class: 'mono' }, i.interface), ' ', h('span', { class: 'muted small' }, family(i.family))),
        h('td', { class: 'mono' }, i.local_ip || '—'),
        h('td', { class: 'mono' }, i.public_ip || '—'),
        h('td', null, country(i.country, expected), disagreement(i)),
        h('td', { class: 'small' }, sourceLabel(i), i.provider ? h('div', { class: 'muted' }, providerHost(i.provider)) : null),
        h('td', { class: 'small nowrap', title: fmtDateTime(i.checked_at) }, relTime(i.checked_at)))))))
    : h('p', { class: 'empty' }, 'Данных пока нет: внешний IP интерфейса проверяется при первом соединении через него к наблюдаемому адресу.');
  return h('section', { class: 'panel' },
    h('div', { class: 'panel-head' }, h('h2', null, 'Что видят серверы'),
      h('span', { class: 'muted' }, 'Внешний IP и страна для каждого интерфейса, через который шёл трафик. Зелёным отмечены разрешённые страны.')),
    body);
}

function detailText(detail) {
  if (!detail) return '';
  return Object.entries(detail)
    .map(([k, v]) => `${k}: ${v !== null && typeof v === 'object' ? JSON.stringify(v) : v}`)
    .join('; ');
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
          b.detail && Object.keys(b.detail).length ? h('span', { class: 'detail mono' }, detailText(b.detail)) : null);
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
