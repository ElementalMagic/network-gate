// Настройки: global options. Inputs write straight into the draft; the view
// is rebuilt only when the config is (re)loaded so typing keeps focus.
import { h, replace } from './dom.js';
import { state, on, touch } from './state.js';
import { countryChips } from './chips.js';

let root;

export function mount(el) {
  root = el;
  on('config', render);
  on('errors', showErrors);
  render();
}

const restartTag = () => h('span', { class: 'tag', title: 'netgate читает эту настройку при запуске' }, 'после перезапуска');

function field(id, label, control, hint, { restart = false } = {}) {
  return h('div', { class: 'field', dataset: { field: id } },
    h('div', { class: 'label', id: `${id}-label` }, label, restart ? restartTag() : null),
    control,
    hint ? h('div', { class: 'hint' }, hint) : null,
    h('div', { class: 'err', 'aria-live': 'polite' }));
}

function radios(name, value, options, onPick, labelledBy) {
  return h('div', { class: 'options row', role: 'radiogroup', 'aria-labelledby': labelledBy }, options.map(([v, t, d]) =>
    h('label', { class: 'option' },
      h('input', { type: 'radio', name, value: v, checked: v === value, onchange: () => onPick(v) }),
      h('span', null, h('span', { class: 't' }, t), d ? [h('br'), h('span', { class: 'd' }, d)] : null))));
}

function toggle(id, checked, title, desc, onSet) {
  return h('label', { class: 'option' },
    h('input', { type: 'checkbox', id, checked, onchange: (e) => onSet(e.target.checked) }),
    h('span', null, h('span', { class: 't' }, title), desc ? [h('br'), h('span', { class: 'd' }, desc)] : null));
}

function parsePorts(text) {
  const parts = text.split(/[\s,;]+/).filter(Boolean);
  const ports = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    ports.push(Number(p));
  }
  return ports;
}

function render() {
  if (!root) return;
  const d = state.draft;
  if (!d) {
    replace(root, h('div', { class: 'view-head' }, h('h1', null, 'Настройки')), h('p', { class: 'muted' }, 'Загрузка…'));
    return;
  }

  const chips = countryChips({
    id: 'set-expected',
    value: d.expected_countries,
    onChange: (v) => { d.expected_countries = v; touch('settings'); },
    describedBy: 'expected_countries-label',
  });

  const portsInput = h('input', {
    type: 'text', id: 'set-ports', inputmode: 'numeric', autocomplete: 'off',
    value: d.jail.allow_local_ports.join(', '), placeholder: 'например, 5432, 6379',
    'aria-labelledby': 'jail.allow_local_ports-label',
  });
  portsInput.addEventListener('input', () => {
    const ports = parsePorts(portsInput.value);
    const err = portsInput.closest('.field').querySelector('.err');
    if (!ports || ports.some((p) => p < 1 || p > 65535)) {
      portsInput.setAttribute('aria-invalid', 'true');
      err.textContent = 'Порты — числа от 1 до 65535 через запятую.';
      return;
    }
    portsInput.removeAttribute('aria-invalid');
    err.textContent = '';
    d.jail.allow_local_ports = ports;
    touch('settings');
  });

  const set = (fn) => (v) => { fn(v); touch('settings'); };
  const tz = d.timezone || (d.timezone = { mode: '', exit_ip: '', zone: '', gate: false });
  const tzText = (key, example) => h('input', {type: 'text', value: tz[key] || '', placeholder: example,
    'aria-labelledby': `timezone.${key}-label`, oninput: e => { tz[key] = e.target.value.trim(); touch('settings'); }});

  replace(root,
    h('div', { class: 'view-head' },
      h('div', null,
        h('h1', null, 'Настройки'),
        h('p', { class: 'lede' }, 'Страны, правила и действия применяются сразу после сохранения. Настройки с пометкой «после перезапуска» вступят в силу, когда netgate будет перезапущен.'))),

    h('div', { class: 'panel' },
      h('section', { class: 'settings-group' },
        h('h2', null, 'Страны'),
        field('expected_countries', 'Разрешённые страны', chips.el,
          'Из этих стран ресурсы должны вас видеть. Используются правилами, у которых нет своего списка стран. Код ISO из двух букв (NL, DE) или название по-русски.')),

      h('section', { class: 'settings-group' },
        h('h2', null, 'Поведение'),
        field('default_action', 'Адреса, не попавшие ни в одно правило', radios('default_action', d.default_action, [
          ['allow', 'Пропускать без проверки', 'netgate следит только за адресами из правил'],
          ['check', 'Проверять страну', 'весь трафик пропускается, только если вас видят из разрешённой страны'],
          ['block', 'Блокировать', 'пропускается только то, что явно разрешено правилами'],
        ], set((v) => { d.default_action = v; }), 'default_action-label')),
        field('on_unknown_country', 'Если страну определить не удалось', radios('on_unknown_country', d.on_unknown_country, [
          ['block', 'Блокировать', 'безопасный вариант: нет уверенности — нет соединения'],
          ['allow', 'Пропускать', 'например, если сервисы определения IP недоступны'],
        ], set((v) => { d.on_unknown_country = v; }), 'on_unknown_country-label')),
        field('geo.prefer', 'Страна определяется по', radios('geo_prefer', d.geo.prefer, [
          ['location', 'Местоположению сервера', 'страна дата-центра Cloudflare, ближайшего к серверу VPN, если её подтверждает ещё хотя бы одна база (2ip.io, ipinfo.io, офлайн-база…). Совпадает с тем, что пишут VPN-провайдер и сайты вроде 2ip.io. Подключение без VPN — по данным Cloudflare'],
          ['cloudflare', 'Cloudflare', 'ровно то, что видят ChatGPT, OpenAI, Claude и другие сайты за Cloudflare. Для адресов VPN может отличаться от страны сервера'],
          ['mmdb', 'Офлайн-базе', 'без обращения к сервисам; для адресов VPN часто ошибается'],
        ], set((v) => { d.geo.prefer = v; }), 'geo.prefer-label'),
        'Базы геолокации часто расходятся для адресов VPN: один и тот же сервер в Амстердаме может числиться в Нидерландах, Франции и Бразилии. Все мнения видны на странице «Статус».'),
        field('geo.strict', 'Геолокация', toggle('set-strict', d.geo.strict, 'Строгая проверка',
          'Включено: пропускать, только если разрешены и выбранная страна, и страна по Cloudflare, и страна по офлайн-базе.',
          set((v) => { d.geo.strict = v; })))),

      h('section', { class: 'settings-group' },
        h('h2', null, 'Часовой пояс Mac'),
        field('timezone.mode', 'При совпадении выходного IP', radios('timezone_mode', tz.mode || 'off', [
          ['off', 'Выключено', 'Восстановить исходный часовой пояс macOS'],
          ['preview', 'Только журнал', 'Восстановить исходный пояс и записывать решения в /var/log/netgate.log'],
          ['apply', 'Переключать', 'Меняет пояс всего Mac. Две успешные проверки подряд с IP вне списка возвращают прежние настройки. При недоступной сети пояс сохраняется.'],
        ], set(v => { tz.mode = v; }), 'timezone.mode-label')),
        field('timezone.exit_ip', 'Внешние IP VPN', tzText('exit_ip','192.0.2.1, 192.0.2.2'), 'Укажите один IP или несколько через запятую. Выбранный пояс применяется при совпадении с любым из них на основном маршруте.'),
        field('timezone.zone', 'Часовой пояс', tzText('zone','Europe/Berlin'), 'Имя зоны в формате Регион/Город.'),
        field('timezone.gate', 'Защита трафика', toggle('set-timezone-gate', tz.gate, 'Ждать VPN и часовой пояс',
          'В режиме «Переключать» правила «Проверять страну» пропускают трафик только через указанные IP VPN и после подтверждения часового пояса macOS.',
          set(v => { tz.gate = v; })))),

      h('section', { class: 'settings-group' },
        h('h2', null, 'Журнал'),
        field('log.allowed', 'Какие разрешённые соединения записывать', radios('log_allowed', d.log.allowed, [
          ['none', 'Никакие', 'в журнал попадают только блокировки и ошибки'],
          ['watched', 'Совпавшие с правилами', 'блокировки и разрешённые соединения к наблюдаемым адресам'],
          ['all', 'Все', 'каждое соединение; журнал растёт быстро'],
        ], set((v) => { d.log.allowed = v; }), 'log.allowed-label'),
        'Блокировки записываются всегда.')),

      h('section', { class: 'settings-group' },
        h('h2', null, 'Перехват'),
        field('system_proxy', 'Системный прокси', toggle('set-sysproxy', d.system_proxy,
          'Направлять системный прокси на netgate',
          'На время работы netgate прописывает себя в настройки прокси всех активных сетевых служб и возвращает прежние при выходе.',
          set((v) => { d.system_proxy = v; })), null, { restart: true }),
        field('firewall.enabled', 'Системный перехват', toggle('set-firewall', d.firewall.enabled,
          'Перехватывать весь трафик',
          'pf на macOS, WinDivert на Windows. Видит все программы и протоколы, включая UDP и QUIC, даже если они игнорируют прокси. Нужны права администратора.',
          set((v) => { d.firewall.enabled = v; })), null, { restart: true })),

      h('section', { class: 'settings-group' },
        h('h2', null, 'Изоляция программ'),
        h('p', { class: 'muted small' }, 'Для программ, запущенных через netgate jail: им разрешён выход в сеть только через netgate. Применяется к программам, запущенным после сохранения.'),
        field('jail.allow_localhost', 'Доступ к localhost', toggle('set-localhost', d.jail.allow_localhost,
          'Разрешить любые порты localhost',
          'Выключено по умолчанию: локальный прокси другого приложения позволил бы обойти netgate.',
          set((v) => { d.jail.allow_localhost = v; }))),
        field('jail.allow_local_ports', 'Разрешённые порты localhost', portsInput,
          'Только эти порты, если доступ ко всему localhost выключен. Через запятую.'))),

    h('section', { class: 'panel' },
      h('div', { class: 'panel-head' }, h('h2', null, 'Только в файле настроек'),
        h('span', { class: 'muted' }, 'Эти параметры меняются в YAML-файле и требуют перезапуска.')),
      h('div', { class: 'panel-body' },
        h('dl', { class: 'readonly' },
          h('dt', null, 'Файл'), h('dd', null, (state.status && state.status.config_path) || '—'),
          h('dt', null, 'Прокси'), h('dd', null, d.listen || '—'),
          h('dt', null, 'Панель'), h('dd', null, d.ui.listen || '—'),
          h('dt', null, 'Журнал'), h('dd', null, d.log.file || '—'),
          h('dt', null, 'Офлайн-база стран'), h('dd', null, d.geo.mmdb || '—'),
          h('dt', null, 'Интерфейс реального местоположения'), h('dd', null, d.egress.source_interface || 'auto'),
          h('dt', null, 'Кэш внешнего IP'), h('dd', null, d.egress.cache_ttl || '—')))));
  showErrors();
}

function showErrors() {
  if (!root) return;
  for (const el of root.querySelectorAll('.field[data-field]')) {
    const own = state.errors.filter((e) => e.field === el.dataset.field);
    const err = el.querySelector('.err');
    if (!err) continue;
    err.textContent = own.map((e) => e.text).join(' ');
  }
}
