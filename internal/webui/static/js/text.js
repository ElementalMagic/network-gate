// Russian labels and translations of the daemon's English messages.
// Untranslated fragments are left as they are; the original is always
// available in a tooltip.

export const ACTION = {
  check: 'Проверять страну',
  allow: 'Всегда пропускать',
  block: 'Всегда блокировать',
};

export const CHECK = {
  visible: 'видимую страну',
  source: 'реальную страну',
  both: 'видимую и реальную страны',
};

export const VERDICT = { allow: 'пропущено', block: 'заблокировано', error: 'ошибка' };

export const DEFAULT_ACTION = {
  allow: 'пропускаются без проверки',
  check: 'проходят проверку страны',
  block: 'блокируются',
};

export const BACKEND = {
  proxy: 'Прокси (HTTP и SOCKS5)',
  pf: 'Брандмауэр pf',
  windivert: 'WinDivert',
  redirect: 'Перенаправление программ',
};

const KIND = { visible: 'видимая', source: 'реальная' };

const capitalize = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

// "proxy 127.0.0.1:10809" is a VPN app's local proxy, not an interface.
const via = (ifc) => ifc.replace(/^proxy /, 'прокси ');

const REASONS = [
  [/\b(visible|source) country ([A-Z]{2}) \(([^()]*?) via ([^()]*?)\) is not in \[([^\]]*)\]/g,
    (_, k, cc, ip, ifc, list) => `${KIND[k]} страна ${cc} (${ip} через ${via(ifc)}) не входит в [${list}]`],
  [/\b(visible|source) country ([A-Z]{2}) \(([^()]*?) via ([^()]*?)\) is allowed/g,
    (_, k, cc, ip, ifc) => `${KIND[k]} страна ${cc} (${ip} через ${via(ifc)}) разрешена`],
  [/\b(visible|source) country is (\S+) by the IP service but (\S+) by the offline database \(([^()]*?) via ([^()]*?)\); geo\.strict requires both in \[([^\]]*)\]/g,
    (_, k, svc, db, ip, ifc, list) => `${KIND[k]} страна по сервису определения IP — ${svc}, по офлайн-базе — ${db} (${ip} через ${via(ifc)}); строгая геолокация требует, чтобы обе были в [${list}]`],
  [/\b(visible|source) country unknown \(([^()]*?) via ([^()]*?)\)/g,
    (_, k, ip, ifc) => `${KIND[k]} страна не определена (${ip} через ${via(ifc)})`],
  [/\b(visible|source) country unknown/g, (_, k) => `${KIND[k]} страна не определена`],
  [/, allowed by on_unknown_country/g, ', пропущено по настройке on_unknown_country'],
  [/\ballowed by rule /g, 'разрешено правилом '],
  [/\bblocked by rule /g, 'заблокировано правилом '],
  [/\ballowed by default_action/g, 'разрешено настройкой default_action'],
  [/\bblocked by default_action/g, 'заблокировано настройкой default_action'],
  [/\bdns lookup failed: /g, 'не удалось получить адрес домена: '],
  [/ \(cannot verify country\)/g, ' (страну проверить невозможно)'],
  [/ \((\d+) of (\d+) addresses blocked\)/g, ' (заблокировано адресов: $1 из $2)'],
  [/\bno such host\b/g, 'такого домена нет'],
  [/\bno addresses for /g, 'нет адресов для '],
  [/\bverdict changed for an open connection: /g, 'решение изменилось для открытого соединения: '],
];

export function reason(text) {
  if (!text) return '';
  let out = text;
  for (const [re, rep] of REASONS) out = out.replace(re, rep);
  return capitalize(out);
}

const FIELD_NAMES = {
  expected_countries: 'Разрешённые страны',
  default_action: 'Адреса вне правил',
  on_unknown_country: 'Если страна не определена',
  'log.allowed': 'Журнал',
  'log.level': 'Уровень подробности консоли',
  'jail.allow_local_ports': 'Порты localhost',
};

const CONFIG_ERRORS = [
  [/"([^"]*)" is not an ISO 3166-1 alpha-2 code \(e\.g\. NL, DE, RU\)/g, '«$1» — не двухбуквенный код страны (например, NL, DE, RU)'],
  [/^default_action is check but expected_countries is empty$/, 'Чтобы проверять все адреса (default_action: check), укажите хотя бы одну разрешённую страну'],
  [/must be allow, check or block, got "([^"]*)"/g, 'допустимо allow, check или block, указано «$1»'],
  [/must be allow or block, got "([^"]*)"/g, 'допустимо allow или block, указано «$1»'],
  [/must be none, watched or all, got "([^"]*)"/g, 'допустимо none, watched или all, указано «$1»'],
  [/must be debug, info, warn or error, got "([^"]*)"/g, 'допустимо debug, info, warn или error, указано «$1»'],
  [/^action /, 'действие: '],
  [/^check must be visible, source or both, got "([^"]*)"/, 'проверяемая страна: допустимо visible, source или both, указано «$1»'],
  [/invalid port (-?\d+)/g, 'недопустимый порт $1'],
  [/^duplicate rule name$/, 'такое имя уже есть у другого правила'],
  [/^countries: /, 'страны: '],
  [/^no countries and no expected_countries to check against$/, 'не заданы страны ни в правиле, ни в настройках (разрешённые страны)'],
  [/^needs match entries, files or apps$/, 'укажите адреса, файлы со списками или программы'],
  [/invalid domain or IP "([^"]*)"/g, 'неверный домен или IP «$1»'],
  [/invalid CIDR "([^"]*)"/g, 'неверная подсеть «$1»'],
  [/\bempty entry\b/g, 'пустая запись'],
  [/^open (.+): no such file or directory$/, 'файл не найден: $1'],
  [/^open (.+): The system cannot find the (?:file|path) specified\.$/, 'файл не найден: $1'],
  [/^json: unknown field "([^"]*)"$/, 'неизвестное поле «$1»'],
];

function translateConfigMessage(msg) {
  let out = msg;
  for (const [re, rep] of CONFIG_ERRORS) out = out.replace(re, rep);
  return out;
}

// Splits a PUT /api/config 400 response into structured errors:
// { text (Russian), original, rule (index or -1), ruleName, field }.
export function configErrors(body) {
  const raw = (body && (body.errors && body.errors.length ? body.errors : [body.error])) || [];
  return raw.filter(Boolean).map((original) => {
    const e = { original, rule: -1, ruleName: '', field: '', text: '' };
    const m = original.match(/^rules\[(\d+)\] \((.*?)\): (.*)$/);
    if (m) {
      e.rule = Number(m[1]);
      e.ruleName = m[2];
      e.text = capitalize(translateConfigMessage(m[3]));
      return e;
    }
    const f = original.match(/^([a-z_]+(?:\.[a-z_]+)?): (.*)$/);
    if (f && FIELD_NAMES[f[1]]) {
      e.field = f[1];
      e.text = `${FIELD_NAMES[f[1]]}: ${translateConfigMessage(f[2])}`;
      return e;
    }
    if (original.startsWith('default_action is check')) e.field = 'expected_countries';
    e.text = capitalize(translateConfigMessage(original));
    return e;
  });
}
