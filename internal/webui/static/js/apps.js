// Programs for rules: a picker over the running programs (grouped by
// category, with search) and the "Программы" field of the rule editor.
import { h, replace, icon, lines, plural, debounce, fmtTime } from './dom.js';
import { api } from './api.js';
import { state } from './state.js';

// [key, section title, filter label, icon]
const CATS = [
  ['browser', 'Браузеры', 'Браузеры', 'globe'],
  ['ai', 'ИИ-ассистенты', 'ИИ', 'spark'],
  ['chat', 'Мессенджеры и почта', 'Общение', 'chat'],
  ['dev', 'Терминалы и разработка', 'Разработка', 'terminal'],
  ['cli', 'Запущено в терминале', 'В терминале', 'prompt'],
  ['app', 'Приложения', 'Приложения', 'grid'],
  ['vpn', 'VPN и прокси', 'VPN', 'shield'],
  ['background', 'Фоновые программы', 'Фоновые', 'cog'],
  ['system', 'Системные процессы', 'Системные', 'cpu'],
];
const NOTES = {
  cli: 'Обычно проще выбрать сам терминал: правило для него действует на всё, что в нём запущено.',
  vpn: 'Правило для самого VPN-клиента обычно не нужно: он соединяется только со своим сервером.',
  system: 'Службы операционной системы. Правила для них нужны редко.',
};

let cache = null; // last /api/programs answer
let inflight = null;

function fetchPrograms() {
  inflight ||= api('GET', '/api/programs')
    .then((r) => { cache = r; return r; })
    .finally(() => { inflight = null; });
  return inflight;
}

// Entries are compared the way netgate matches them: case-insensitively,
// "chrome" = "chrome.exe", "Terminal" = "Terminal.app".
const norm = (s) => String(s).trim().toLowerCase().replace(/[\\/]+$/, '').replace(/\.(exe|app)$/, '');
const baseName = (s) => String(s).replace(/[\\/]+$/, '').split(/[\\/]/).pop().replace(/\.(app|exe)$/i, '');

function keysOf(p) {
  const k = new Set([norm(p.entry)]);
  if (p.path) k.add(norm(p.path));
  if (p.kind === 'app') k.add(norm(p.name));
  return k;
}

function findProgram(entry, programs) {
  const k = norm(entry);
  return (programs || []).find((p) => keysOf(p).has(k)) || null;
}

function hue(s) {
  let x = 7;
  for (const c of s) x = (x * 31 + c.codePointAt(0)) >>> 0;
  return x % 360;
}

function avatar(name) {
  const letter = (String(name).match(/[\p{L}\p{N}]/u) || ['?'])[0].toUpperCase();
  const el = h('span', { class: 'av', 'aria-hidden': 'true' }, letter);
  el.style.setProperty('--h', String(hue(String(name).toLowerCase())));
  return el;
}

const ico = (name) => {
  const svg = icon(name);
  svg.classList.add('ico');
  return svg;
};

// ---------- picker ----------

// pickPrograms opens the picker; resolves to the chosen entries, or null
// when cancelled.
export function pickPrograms(selected) {
  const dlg = document.getElementById('apps-dialog');
  return new Promise((resolve) => {
    const sel = new Map(selected.map((e) => [norm(e), e]));
    // Entries chosen earlier or typed in that are not running stay listed
    // while the dialog is open, so unticking them can be undone.
    const extras = [...selected];
    const ui = { q: '', cat: 'all', net: false };
    let data = cache;
    let error = '';
    let loading = false;
    let settled = false;

    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
      if (dlg.open) dlg.close();
    };

    const search = h('input', {
      type: 'search', id: 'apps-search', autocomplete: 'off', spellcheck: 'false',
      placeholder: 'Поиск: название, процесс или путь', 'aria-label': 'Поиск программ',
    });
    const refresh = h('button', { type: 'button', class: 'btn', title: 'Обновить список', onclick: () => load() }, icon('refresh'), h('span', { class: 'lbl' }, 'Обновить'));
    const net = h('input', { type: 'checkbox', onchange: () => { ui.net = net.checked; draw(); } });
    const cats = h('div', { class: 'cat-filter', role: 'group', 'aria-label': 'Категории' });
    const list = h('div', { class: 'picker-list', id: 'apps-list' });
    const stamp = h('span', { class: 'picker-stamp muted' });
    const count = h('span', { class: 'picker-count', 'aria-live': 'polite' });
    const manual = h('input', {
      type: 'text', autocomplete: 'off', spellcheck: 'false',
      placeholder: 'Нет в списке? Имя или путь', 'aria-label': 'Добавить программу вручную',
    });

    const isOn = (p) => [...keysOf(p)].some((k) => sel.has(k));
    const label = (entry) => {
      const p = findProgram(entry, data && data.programs);
      return p ? p.name : baseName(entry);
    };

    function toggle(p, on) {
      if (on) sel.set(norm(p.entry), p.entry);
      else for (const k of keysOf(p)) sel.delete(k);
      redraw();
    }

    function addManual() {
      const v = manual.value.trim();
      if (!v) { manual.focus(); return; }
      const p = findProgram(v, data && data.programs);
      if (p) {
        sel.set(norm(p.entry), p.entry);
      } else {
        sel.set(norm(v), v);
        if (!extras.some((e) => norm(e) === norm(v))) extras.push(v);
      }
      manual.value = '';
      ui.q = '';
      search.value = '';
      draw();
      manual.focus();
    }

    function load() {
      loading = true;
      error = '';
      draw();
      fetchPrograms()
        .then((r) => { data = r; })
        .catch((e) => { error = e.message; })
        .finally(() => { loading = false; draw(); });
    }

    function row(p) {
      const on = isOn(p);
      const via = p.via || [];
      const coveredBy = !on && via.find((v) => sel.has(norm(v)));
      const partly = !on && !coveredBy && (p.from || []).find((v) => sel.has(norm(v)));
      const fromApp = via.find((v) => { const a = findProgram(v, data.programs); return a && a.kind === 'app'; }) || via[0];
      const others = (p.names || []).filter((n) => norm(n) !== norm(p.name)).slice(0, 3);
      const meta = [];
      if (p.processes > 1) meta.push(`${p.processes} ${plural(p.processes, 'процесс', 'процесса', 'процессов')}`);
      if (others.length) meta.push(others.join(', ') + ((p.names || []).length - 1 > others.length ? '…' : ''));
      if (p.path) meta.push(p.path);

      const cb = h('input', { type: 'checkbox', checked: on, 'aria-label': p.name, onchange: () => toggle(p, cb.checked) });
      return h('label', { class: `prog${on ? ' on' : ''}${coveredBy ? ' covered' : ''}`, dataset: { key: norm(p.entry) }, title: p.path || p.entry },
        cb,
        avatar(p.name),
        h('span', { class: 'prog-main' },
          h('span', { class: 'prog-title' },
            h('span', { class: 'prog-name' }, p.name),
            norm(p.entry) !== norm(p.name) && !p.entry.includes('/') ? h('code', { class: 'prog-entry' }, p.entry) : null),
          meta.length ? h('span', { class: 'prog-meta' }, meta.join(' · ')) : null),
        h('span', { class: 'prog-badges' },
          coveredBy ? h('span', { class: 'badge check' }, `уже входит через ${label(coveredBy)}`) : null,
          partly ? h('span', { class: 'prog-via', title: 'Под правилом только те копии, что запущены оттуда' }, `частично через ${label(partly)}`) : null,
          !coveredBy && !partly && fromApp ? h('span', { class: 'prog-via' }, `из ${label(fromApp)}`) : null,
          p.sockets > 0
            ? h('span', { class: 'prog-net', title: 'Соединения с другими компьютерами прямо сейчас' }, h('span', { class: 'dot' }),
              `${p.sockets} ${plural(p.sockets, 'соединение', 'соединения', 'соединений')}`)
            : null));
    }

    function extraRow(entry) {
      const key = norm(entry);
      const cb = h('input', {
        type: 'checkbox', checked: sel.has(key), 'aria-label': baseName(entry),
        onchange: () => { if (cb.checked) sel.set(key, entry); else sel.delete(key); redraw(); },
      });
      return h('label', { class: `prog${sel.has(key) ? ' on' : ''}`, dataset: { key } },
        cb,
        avatar(baseName(entry)),
        h('span', { class: 'prog-main' },
          h('span', { class: 'prog-title' }, h('span', { class: 'prog-name' }, baseName(entry)),
            norm(baseName(entry)) !== key ? h('code', { class: 'prog-entry' }, entry) : null),
          h('span', { class: 'prog-meta' }, 'сейчас не запущена — правило подействует, когда она запустится')),
        h('span', { class: 'prog-badges' }));
    }

    function section(title, iconName, items, note) {
      return h('section', { class: 'picker-sec' },
        h('h3', null, ico(iconName), title, h('span', { class: 'n' }, items.length)),
        note ? h('p', { class: 'picker-note' }, note) : null,
        items);
    }

    function draw() {
      count.textContent = sel.size
        ? `Выбрано: ${sel.size}`
        : 'Ничего не выбрано — правило для всех программ';
      stamp.textContent = data && data.time ? `обновлено в ${fmtTime(data.time)}` : '';
      refresh.disabled = loading;

      const programs = (data && data.programs) || [];
      const q = ui.q.trim().toLowerCase();
      const hit = (s) => String(s || '').toLowerCase().includes(q);
      const found = programs.filter((p) => (!q || hit(p.name) || hit(p.entry) || hit(p.path) || (p.names || []).some(hit))
        && (!ui.net || p.sockets > 0));
      const counts = {};
      for (const p of found) counts[p.category] = (counts[p.category] || 0) + 1;
      if (ui.cat !== 'all' && !counts[ui.cat]) ui.cat = 'all';

      const chip = (key, text, n) => h('button', {
        type: 'button', class: 'cat', 'aria-pressed': String(ui.cat === key),
        onclick: () => { ui.cat = key; draw(); },
      }, text, h('span', { class: 'n' }, n));
      replace(cats,
        chip('all', 'Все', found.filter((p) => p.category !== 'system').length),
        CATS.filter(([k]) => counts[k]).map(([k, , short]) => chip(k, short, counts[k])));

      const missing = extras.filter((e) => !findProgram(e, programs) && (!q || hit(e)));
      const body = [];
      if (missing.length && ui.cat === 'all' && !ui.net) {
        body.push(section('Выбраны, но сейчас не запущены', 'pause', missing.map(extraRow)));
      }
      if (loading && !programs.length) {
        body.push(h('div', { class: 'picker-empty' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), 'Собираю список запущенных программ…'));
      } else if (error && !programs.length) {
        body.push(h('div', { class: 'notice error' }, `Список программ недоступен: ${error}. Программу можно добавить вручную внизу окна.`));
      } else {
        const shown = found.filter((p) => (ui.cat === 'all' ? p.category !== 'system' : p.category === ui.cat));
        for (const [k, title, , iconName] of CATS) {
          const items = shown.filter((p) => p.category === k)
            .sort((a, b) => (b.sockets > 0) - (a.sockets > 0) || a.name.localeCompare(b.name, 'ru'));
          if (items.length) body.push(section(title, iconName, items.map(row), NOTES[k]));
        }
        const hiddenSystem = ui.cat === 'all' ? counts.system || 0 : 0;
        if (!shown.length && !missing.length) {
          body.push(h('div', { class: 'picker-empty' },
            q ? `Ничего не найдено по «${ui.q.trim()}».` : 'Нет программ под эти условия.',
            ' Если программа сейчас не запущена, добавьте её вручную внизу окна.'));
        }
        if (hiddenSystem) {
          body.push(h('p', { class: 'picker-more' },
            `Скрыто ${hiddenSystem} ${plural(hiddenSystem, 'системный процесс', 'системных процесса', 'системных процессов')}. `,
            h('button', { type: 'button', class: 'link', onclick: () => { ui.cat = 'system'; draw(); } }, 'Показать')));
        }
        if (error) body.push(h('div', { class: 'notice error' }, `Не удалось обновить список: ${error}`));
      }
      replace(list, body);
    }

    // Redraw without losing the keyboard focus and the scroll position.
    function redraw() {
      const key = document.activeElement && document.activeElement.closest('.prog')?.dataset.key;
      const top = list.scrollTop;
      draw();
      list.scrollTop = top;
      if (key) list.querySelector(`.prog[data-key="${CSS.escape(key)}"] input`)?.focus();
    }

    search.addEventListener('input', debounce(() => { ui.q = search.value; draw(); }, 80));
    search.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter') return;
      e.preventDefault();
      const rows = list.querySelectorAll('.prog input');
      if (rows.length === 1) rows[0].click();
    });
    manual.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); addManual(); }
    });

    const form = h('form', { method: 'dialog', class: 'picker', novalidate: true, onsubmit: (e) => { e.preventDefault(); finish([...sel.values()]); } },
      h('div', { class: 'dialog-head picker-head' },
        h('div', null,
          h('h2', { id: 'apps-dialog-title' }, 'Выбор программ'),
          h('p', { class: 'muted' }, 'Отметьте программы, на которые действует правило. Всё, что запущено из них, тоже под правилом: выбрав Терминал, вы охватите и curl, и git в нём.')),
        h('button', { type: 'button', class: 'btn icon ghost', title: 'Закрыть', 'aria-label': 'Закрыть', onclick: () => finish(null) }, icon('close'))),
      h('div', { class: 'picker-tools' },
        h('div', { class: 'picker-search' }, ico('search'), search),
        refresh,
        cats,
        h('div', { class: 'picker-opts' },
          h('label', { class: 'check-inline' }, net, 'Только те, что сейчас в сети'),
          stamp)),
      list,
      h('div', { class: 'dialog-foot picker-foot' },
        h('div', { class: 'picker-manual' }, manual, h('button', { type: 'button', class: 'btn', onclick: addManual }, icon('plus'), 'Добавить')),
        count,
        h('button', { type: 'button', class: 'btn ghost', onclick: () => finish(null) }, 'Отмена'),
        h('button', { type: 'submit', class: 'btn primary' }, 'Готово')));

    dlg.addEventListener('close', () => finish(null), { once: true });
    replace(dlg, form);
    dlg.showModal();
    search.focus();
    if (data) draw();
    load(); // fresh list every time; the cached one is shown meanwhile
  });
}

// ---------- the rule editor field ----------

// appsField shows the chosen programs as chips with a button that opens the
// picker; typing entries by hand is the secondary way.
export function appsField({ value, id = 'rule-apps', onChange = () => {} }) {
  let apps = [...value];
  let manualOpen = false;

  const chips = h('div', { class: 'app-chips', id, role: 'list', 'aria-label': 'Выбранные программы' });
  const text = h('textarea', {
    id: `${id}-text`, rows: 4, spellcheck: 'false', hidden: true,
    'aria-label': 'Программы, по одной на строку',
    placeholder: 'По одной на строку:\nTerminal\ncurl\n/Applications/Telegram.app',
  });
  text.addEventListener('input', () => { apps = lines(text.value); drawChips(); onChange(apps); });

  const pick = h('button', {
    type: 'button', class: 'btn primary', id: `${id}-pick`,
    onclick: async () => {
      const r = await pickPrograms(apps);
      if (r) { apps = r; sync(); onChange(apps); }
      pick.focus();
    },
  }, icon('grid'), 'Выбрать из запущенных…');
  const manualBtn = h('button', {
    type: 'button', class: 'btn ghost', 'aria-expanded': 'false', 'aria-controls': text.id,
    onclick: () => {
      manualOpen = !manualOpen;
      text.hidden = !manualOpen;
      manualBtn.setAttribute('aria-expanded', String(manualOpen));
      manualBtn.textContent = manualOpen ? 'Скрыть ручной ввод' : 'Ввести вручную';
      if (manualOpen) text.focus();
    },
  }, 'Ввести вручную');

  function chip(entry, i) {
    const p = cache && findProgram(entry, cache.programs);
    const name = p ? p.name : baseName(entry);
    const showEntry = norm(name) !== norm(entry) && !/[\\/]/.test(entry);
    return h('span', { class: 'chip app-chip', role: 'listitem', title: entry },
      avatar(name),
      h('span', null, name),
      showEntry ? h('code', { class: 'prog-entry' }, entry) : null,
      h('button', {
        type: 'button', title: `Убрать ${name}`, 'aria-label': `Убрать ${name}`,
        onclick: () => { apps.splice(i, 1); sync(); onChange(apps); pick.focus(); },
      }, '×'));
  }

  // pf (macOS) sees addresses, not programs: rules for chosen programs
  // hold there only for what runs in `netgate shell`/`jail` or uses the proxy.
  const pfNote = h('div', { class: 'notice info apps-note', hidden: true },
    'Перенаправление программ выключено (firewall.disable_app_redirect), поэтому на macOS выбор программ действует только для того, что запущено через ',
    h('code', null, 'netgate shell'), ' / ', h('code', null, 'netgate jail'),
    ', и для программ, настроенных на прокси netgate.');

  function drawChips() {
    if (!apps.length) {
      replace(chips, h('span', { class: 'app-all', role: 'listitem' }, ico('grid'), 'Все программы'));
    } else {
      replace(chips, apps.map(chip));
    }
    const backends = (state.status && state.status.backends) || [];
    // pf alone cannot tell programs apart; the relay ("redirect") does it.
    pfNote.hidden = !apps.length || !backends.some((b) => b.name === 'pf' && b.active)
      || backends.some((b) => b.name === 'redirect' && b.active);
  }

  function sync() {
    text.value = apps.join('\n');
    drawChips();
  }

  sync();
  // Names and icons for the chips; the picker reuses the answer.
  if (!cache) fetchPrograms().then(drawChips, () => {});

  return {
    el: h('div', { class: 'apps-field' }, chips, h('div', { class: 'apps-actions' }, pick, manualBtn), text, pfNote),
    get: () => [...apps],
  };
}
