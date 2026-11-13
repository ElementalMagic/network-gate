// Russian names for common ISO 3166-1 alpha-2 codes; unknown codes fall back
// to the code itself.
import { h } from './dom.js';

export const COUNTRIES = {
  RU: 'Россия', NL: 'Нидерланды', DE: 'Германия', CZ: 'Чехия', US: 'США',
  GB: 'Великобритания', FR: 'Франция', FI: 'Финляндия', SE: 'Швеция', PL: 'Польша',
  TR: 'Турция', KZ: 'Казахстан', AM: 'Армения', GE: 'Грузия', RS: 'Сербия',
  BY: 'Беларусь', UA: 'Украина', LV: 'Латвия', LT: 'Литва', EE: 'Эстония',
  AT: 'Австрия', CH: 'Швейцария', IT: 'Италия', ES: 'Испания', PT: 'Португалия',
  BE: 'Бельгия', LU: 'Люксембург', IE: 'Ирландия', NO: 'Норвегия', DK: 'Дания',
  IS: 'Исландия', GR: 'Греция', CY: 'Кипр', BG: 'Болгария', RO: 'Румыния',
  HU: 'Венгрия', SK: 'Словакия', SI: 'Словения', HR: 'Хорватия', ME: 'Черногория',
  MD: 'Молдова', AZ: 'Азербайджан', UZ: 'Узбекистан', KG: 'Киргизия', TJ: 'Таджикистан',
  MN: 'Монголия', CN: 'Китай', HK: 'Гонконг', TW: 'Тайвань', JP: 'Япония',
  KR: 'Южная Корея', SG: 'Сингапур', MY: 'Малайзия', TH: 'Таиланд', VN: 'Вьетнам',
  ID: 'Индонезия', IN: 'Индия', AE: 'ОАЭ', IL: 'Израиль', EG: 'Египет',
  ZA: 'ЮАР', CA: 'Канада', MX: 'Мексика', BR: 'Бразилия', AR: 'Аргентина',
  AU: 'Австралия', NZ: 'Новая Зеландия',
};

export function countryName(code) {
  return (code && COUNTRIES[code.toUpperCase()]) || code || 'не определена';
}

// Accepts "nl", "NL" or a Russian name ("Нидерланды"); returns the code or ''.
export function parseCountry(text) {
  const t = text.trim();
  if (/^[a-z]{2}$/i.test(t)) return t.toUpperCase();
  const lower = t.toLowerCase();
  for (const [code, name] of Object.entries(COUNTRIES)) {
    if (name.toLowerCase() === lower) return code;
  }
  return '';
}

// Stamp state relative to an allow-list: ok / bad, or neutral without a list.
function stateFor(code, allowed) {
  if (!code) return 'unknown';
  if (!allowed) return '';
  return allowed.includes(code) ? 'ok' : 'bad';
}

// The bordered two-letter "stamp" used for every country in the UI.
export function stamp(code, allowed, { big = false } = {}) {
  const cls = ['cc', stateFor(code, allowed), big ? 'big' : ''].filter(Boolean).join(' ');
  return h('span', { class: cls, title: countryName(code) }, code || '??');
}

// Stamp plus the country's name.
export function country(code, allowed) {
  return h('span', { class: 'country' }, stamp(code, allowed), h('span', null, countryName(code)));
}

export function countryDatalist(id) {
  return h('datalist', { id },
    Object.entries(COUNTRIES).map(([code, name]) => h('option', { value: code, label: name })));
}
