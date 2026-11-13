// Правила: ordered list (first match wins), reorder by drag or arrows,
// add/edit in a dialog. Changes go to the draft; the save bar sends them.
import { h, replace, icon, gripIcon, lines, toast, plural } from './dom.js';
import { stamp, countryName } from './countries.js';
import { ACTION, CHECK, DEFAULT_ACTION } from './text.js';
import { state, on, touch, ruleErrors, dropRuleErrors } from './state.js';
import { countryChips } from './chips.js';

let root;
let flashName = '';

export function mount(el) {
  root = el;
  on('config', render);
  on('draft', render);
  on('errors', render);
  render();
}

const rules = () => state.draft.rules;

function move(from, to) {
  const list = rules();
  if (to < 0 || to >= list.length || from === to) return;
  const [r] = list.splice(from, 1);
  list.splice(to, 0, r);
  flashName = r.name;
  touch('rules');
}

function remove(i) {
  const [r] = rules().splice(i, 1);
  touch('rules');
  toast(`Правило «${r.name}» удалено. Нажмите «Сохранить», чтобы применить.`);
}

function preview(list, max) {
  const shown = list.slice(0, max).join(', ');
  const rest = list.length - max;
  return rest > 0 ? [shown, h('span', { class: 'more' }, ` и ещё ${rest}`)] : shown;
}

function actionBadge(r) {
  if (r.action === 'allow') return h('span', { class: 'badge allow' }, 'Пропускать');
  if (r.action === 'block') return h('span', { class: 'badge block' }, 'Блокировать');
  return h('span', { class: 'badge check' }, `Проверять ${CHECK[r.check] || r.check}`);
}

function ruleRow(r, i, total) {
  const errs = ruleErrors(i);
  const expected = state.draft.expected_countries;
  const countries = r.countries.length ? r.countries : expected;
  const targets = [...r.match];
  const facts = [];
  if (r.action === 'check') {
    facts.push(h('span', null, 'Разрешены: ',
      countries.length
        ? countries.map((c, k) => [k ? ' ' : '', stamp(c, countries)])
        : h('b', null, 'страны не заданы'),
      r.countries.length ? '' : h('span', { class: 'muted' }, ' (из настроек)')));
  }
  facts.push(h('span', null, 'Программы: ', h('b', null, r.apps.length ? r.apps.join(', ') : 'все')));
  if (r.files.length) facts.push(h('span', null, 'Списки: ', h('b', { class: 'mono' }, r.files.join(', '))));

  const li = h('li', {
    class: `rule${errs.length ? ' has-error' : ''}${r.name === flashName ? ' new-flash' : ''}`,
    dataset: { index: i },
  },
  h('span', { class: 'handle', title: 'Перетащите, чтобы изменить порядок', 'aria-hidden': 'true' }, gripIcon()),
  h('span', { class: 'pos' }, i + 1),
  h('div', { class: 'body' },
    h('div', { class: 'title' }, h('span', { class: 'name' }, r.name), actionBadge(r)),
    targets.length
      ? h('div', { class: 'targets' }, preview(targets, 6))
      : r.apps.length && !r.files.length
        ? h('div', { class: 'targets' }, h('span', { class: 'more' }, 'Все адреса этих программ'))
        : null,
    h('div', { class: 'facts' }, facts),
    errs.length ? h('ul', { class: 'rule-errors' }, errs.map((e) => h('li', { title: e.original }, e.text))) : null),
  h('div', { class: 'actions' },
    h('button', { type: 'button', class: 'btn icon ghost', title: 'Выше', 'aria-label': `Переместить «${r.name}» выше`, disabled: i === 0, onclick: () => move(i, i - 1) }, icon('up')),
    h('button', { type: 'button', class: 'btn icon ghost', title: 'Ниже', 'aria-label': `Переместить «${r.name}» ниже`, disabled: i === total - 1, onclick: () => move(i, i + 1) }, icon('down')),
    h('button', { type: 'button', class: 'btn', onclick: () => openEditor(i) }, icon('edit'), 'Изменить'),
    h('button', { type: 'button', class: 'btn icon ghost danger', title: 'Удалить', 'aria-label': `Удалить правило «${r.name}»`, onclick: () => remove(i) }, icon('trash'))));
  return li;
}

function render() {
  if (!root) return;
  if (!state.draft) {
    replace(root, h('div', { class: 'view-head' }, h('h1', null, 'Правила')), h('p', { class: 'muted' }, 'Загрузка…'));
    return;
  }
  const list = rules();
  const ul = h('ol', { class: 'rules panel', 'aria-label': 'Правила по порядку' }, list.map((r, i) => ruleRow(r, i, list.length)));
  enableDrag(ul);
  const def = state.draft.default_action;
  replace(root,
    h('div', { class: 'view-head' },
      h('div', null,
        h('h1', null, 'Правила'),
        h('p', { class: 'lede' }, 'Проверяются сверху вниз, срабатывает первое совпавшее. Порядок меняется перетаскиванием или стрелками.')),
      h('button', { type: 'button', class: 'btn primary', onclick: () => openEditor(-1) }, icon('plus'), 'Добавить правило')),
    list.length ? ul : h('div', { class: 'panel empty' }, 'Правил нет. Добавьте первое: например, домены сервиса, который должен видеть вас только из разрешённой страны.'),
    h('p', { class: 'muted' },
      `Адреса, не совпавшие ни с одним правилом, ${DEFAULT_ACTION[def] || def}. `,
      h('a', { href: '#settings' }, 'Изменить в настройках')));
  flashName = '';
}

// ---------- drag and drop ----------

function enableDrag(ul) {
  let from = -1;
  const clearMarks = () => ul.querySelectorAll('.drop-before, .drop-after').forEach((n) => n.classList.remove('drop-before', 'drop-after'));
  ul.addEventListener('pointerdown', (e) => {
    const handle = e.target.closest('.handle');
    if (handle) handle.closest('.rule').draggable = true;
  });
  ul.addEventListener('dragstart', (e) => {
    const li = e.target.closest('.rule');
    if (!li) return;
    from = Number(li.dataset.index);
    li.classList.add('dragging');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', String(from));
  });
  ul.addEventListener('dragover', (e) => {
    const li = e.target.closest('.rule');
    if (from < 0 || !li) return;
    e.preventDefault();
    const r = li.getBoundingClientRect();
    const after = e.clientY > r.top + r.height / 2;
    clearMarks();
    li.classList.add(after ? 'drop-after' : 'drop-before');
  });
  ul.addEventListener('dragleave', (e) => { if (!ul.contains(e.relatedTarget)) clearMarks(); });
  ul.addEventListener('drop', (e) => {
    const li = e.target.closest('.rule');
    if (from < 0 || !li) return;
    e.preventDefault();
    let to = Number(li.dataset.index);
    if (li.classList.contains('drop-after')) to += 1;
    if (to > from) to -= 1;
    clearMarks();
    const f = from;
    from = -1;
    move(f, to);
  });
  ul.addEventListener('dragend', (e) => {
    const li = e.target.closest('.rule');
    if (li) { li.classList.remove('dragging'); li.draggable = false; }
    clearMarks();
    from = -1;
  });
}

// ---------- editor dialog ----------

function radioOptions(name, value, options, onPick) {
  return h('div', { class: 'options row', role: 'radiogroup' }, options.map(([v, title, desc]) =>
    h('label', { class: 'option' },
      h('input', { type: 'radio', name, value: v, checked: v === value, onchange: () => onPick(v) }),
      h('span', null, h('span', { class: 't' }, title), desc ? h('span', { class: 'd' }, h('br'), desc) : null))));
}

function field(label, control, { hint, id, err } = {}) {
  return h('div', { class: 'field' },
    h('label', { class: 'label', for: id }, label),
    control,
    hint ? h('div', { class: 'hint', id: id && `${id}-hint` }, hint) : null,
    h('div', { class: 'err', id: id && `${id}-err`, 'aria-live': 'polite' }, err || ''));
}

function openEditor(index) {
  const dlg = document.getElementById('rule-dialog');
  const isNew = index < 0;
  const src = isNew
    ? { name: '', action: 'check', check: 'visible', countries: [], apps: [], match: [], files: [] }
    : rules()[index];
  const r = JSON.parse(JSON.stringify(src));
  const expected = state.draft.expected_countries;

  const name = h('input', { type: 'text', id: 'rule-name', value: r.name, required: true, autocomplete: 'off', spellcheck: 'false', placeholder: 'например, ai-services' });
  const match = h('textarea', { id: 'rule-match', rows: 6, spellcheck: 'false', placeholder: 'chatgpt.com\n*.openai.com\n203.0.113.0/24' });
  match.value = r.match.join('\n');
  const apps = h('textarea', { id: 'rule-apps', rows: 3, spellcheck: 'false', placeholder: 'Пусто — все программы\nTerminal\ncurl\n/Applications/Telegram.app' });
  apps.value = r.apps.join('\n');
  const files = h('textarea', { id: 'rule-files', rows: 2, spellcheck: 'false', placeholder: 'lists/banks.txt' });
  files.value = r.files.join('\n');
  const chips = countryChips({
    id: 'rule-countries',
    value: r.countries,
    onChange: (v) => { r.countries = v; },
    placeholder: expected.length ? `Пусто — из настроек: ${expected.join(', ')}` : 'Код страны, например NL',
    describedBy: 'rule-countries-hint',
  });

  const checkBlock = h('div', { class: 'two' },
    field('Какую страну проверять', radioOptions('rule-check', r.check, [
      ['visible', 'Видимую', 'страна внешнего IP, который видит сервер (через VPN — страна VPN)'],
      ['source', 'Реальную', 'страна физического подключения в обход VPN'],
      ['both', 'Обе', 'пропускать, только если обе разрешены'],
    ], (v) => { r.check = v; })),
    field('Разрешённые страны', chips.el, {
      id: 'rule-countries',
      hint: expected.length
        ? `Если оставить пустым, используются страны из настроек: ${expected.map(countryName).join(', ')}.`
        : 'Укажите страны: в настройках разрешённые страны не заданы.',
    }));
  checkBlock.hidden = r.action !== 'check';

  const formErr = h('div', { class: 'notice error', hidden: true, role: 'alert' });
  const serverErrs = isNew ? [] : ruleErrors(index);

  const form = h('form', { method: 'dialog', novalidate: true },
    h('div', { class: 'dialog-head' },
      h('h2', { id: 'rule-dialog-title' }, isNew ? 'Новое правило' : `Правило «${r.name}»`)),
    h('div', { class: 'dialog-body' },
      serverErrs.length ? h('ul', { class: 'notice error rule-errors' }, serverErrs.map((e) => h('li', { title: e.original }, e.text))) : null,
      field('Название', name, { id: 'rule-name', hint: 'Видно в журнале. Должно быть уникальным.' }),
      field('Действие', radioOptions('rule-action', r.action, [
        ['check', ACTION.check, 'пропускать, только если страна разрешена'],
        ['allow', ACTION.allow, 'без проверки страны'],
        ['block', ACTION.block, 'не пропускать никогда'],
      ], (v) => { r.action = v; checkBlock.hidden = v !== 'check'; })),
      checkBlock,
      field('Адреса', match, {
        id: 'rule-match',
        hint: 'По одному на строку: example.com — домен и все поддомены, *.example.com — только поддомены, IP-адрес или подсеть (203.0.113.0/24).',
      }),
      field('Программы', apps, {
        id: 'rule-apps',
        hint: 'По одной на строку: имя файла (curl), приложение (Terminal) или полный путь. Правило действует и на программы, запущенные из них. Пусто — все программы. Если адресов нет, правило охватывает все соединения этих программ.',
      }),
      field('Файлы со списками адресов', files, {
        id: 'rule-files',
        hint: 'Необязательно. По одному пути на строку, относительно каталога файла настроек. В файле — по записи на строку, # — комментарий.',
      }),
      formErr),
    h('div', { class: 'dialog-foot' },
      h('span', { class: 'muted' }, 'Применится после «Сохранить».'),
      h('button', { type: 'button', class: 'btn ghost', onclick: () => dlg.close() }, 'Отмена'),
      h('button', { type: 'submit', class: 'btn primary' }, isNew ? 'Добавить' : 'Готово')));

  const setErr = (id, msg) => {
    const el = document.getElementById(`${id}-err`);
    if (el) el.textContent = msg || '';
    const input = document.getElementById(id);
    if (input) input.toggleAttribute('aria-invalid', !!msg);
  };

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!chips.commit()) {
      setErr('rule-countries', 'Код страны — две латинские буквы, например NL.');
      return;
    }
    setErr('rule-countries', '');
    r.name = name.value.trim();
    r.match = lines(match.value);
    r.apps = lines(apps.value);
    r.files = lines(files.value);
    let ok = true;
    const taken = rules().some((o, k) => k !== index && o.name === r.name);
    setErr('rule-name', !r.name ? 'Укажите название.' : taken ? 'Такое название уже есть у другого правила.' : '');
    if (!r.name || taken) ok = false;
    const empty = !r.match.length && !r.files.length && !r.apps.length;
    setErr('rule-match', empty ? 'Укажите адреса, файл со списком или программы.' : '');
    if (empty) ok = false;
    const noCountries = r.action === 'check' && !r.countries.length && !expected.length;
    formErr.hidden = !noCountries;
    formErr.textContent = noCountries ? 'Для проверки страны укажите разрешённые страны в правиле или в настройках.' : '';
    if (noCountries) ok = false;
    if (!ok) {
      const bad = form.querySelector('[aria-invalid="true"]');
      if (bad) bad.focus();
      return;
    }
    if (isNew) {
      rules().push(r);
    } else {
      dropRuleErrors(src.name);
      rules()[index] = r;
    }
    flashName = r.name;
    dlg.close();
    touch('rules');
  });

  replace(dlg, form);
  dlg.showModal();
  name.focus();
}
