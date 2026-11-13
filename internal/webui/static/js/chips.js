// Country code input: a row of stamps plus a text box. Accepts codes
// ("nl", "NL") or Russian names; Enter, comma, space or blur adds the code.
import { h } from './dom.js';
import { countryName, parseCountry, stamp } from './countries.js';

export function countryChips({ id, value, onChange, placeholder = 'Код страны, например NL', describedBy }) {
  let codes = [...value];
  const list = h('span', { class: 'chips-list', role: 'list' });
  const input = h('input', {
    type: 'text', id, list: 'cc-datalist', autocomplete: 'off', spellcheck: 'false',
    placeholder, 'aria-describedby': describedBy,
  });
  const box = h('div', { class: 'chips' }, list, input);
  box.addEventListener('click', (e) => { if (e.target === box) input.focus(); });

  const render = () => {
    list.replaceChildren(...codes.map((code, i) => h('span', { class: 'chip', role: 'listitem' },
      stamp(code), countryName(code),
      h('button', {
        type: 'button', title: `Убрать ${countryName(code)}`, 'aria-label': `Убрать ${countryName(code)}`,
        onclick: () => { codes.splice(i, 1); render(); onChange([...codes]); input.focus(); },
      }, '×'))));
    input.placeholder = codes.length ? '' : placeholder;
  };

  const commit = () => {
    const parts = input.value.split(/[\s,;]+/).filter(Boolean);
    if (!parts.length) { box.removeAttribute('aria-invalid'); return true; }
    const bad = [];
    let changed = false;
    for (const p of parts) {
      const code = parseCountry(p);
      if (!code) { bad.push(p); continue; }
      if (!codes.includes(code)) { codes.push(code); changed = true; }
    }
    input.value = bad.join(' ');
    if (bad.length) {
      box.setAttribute('aria-invalid', 'true');
      input.title = 'Код страны — две латинские буквы (ISO 3166-1), например NL';
    } else {
      box.removeAttribute('aria-invalid');
      input.title = '';
    }
    if (changed) { render(); onChange([...codes]); }
    return !bad.length;
  };

  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ',' || (e.key === ' ' && input.value.trim())) {
      e.preventDefault();
      commit();
    } else if (e.key === 'Backspace' && !input.value && codes.length) {
      codes.pop();
      render();
      onChange([...codes]);
    }
  });
  // Selecting from the datalist fires "input" with the full code.
  input.addEventListener('input', () => {
    if (/^[A-Z]{2}$/.test(input.value) && parseCountry(input.value)) commit();
  });
  input.addEventListener('blur', commit);

  render();
  return {
    el: box,
    input,
    commit,
    set(v) { codes = [...v]; render(); },
  };
}
