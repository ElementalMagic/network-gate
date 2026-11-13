// Shared state: the last saved config, the working draft that the Rules and
// Settings views edit, and the latest /api/status. Saving always sends the
// whole draft.
import { api, ApiError } from './api.js';
import { configErrors } from './text.js';

export const state = {
  config: null, // as saved on the server (normalised)
  draft: null, // working copy
  errors: [], // structured validation errors from the last save attempt
  status: null,
  statusError: null,
  saving: false,
};

const listeners = new Map();

export function on(event, fn) {
  if (!listeners.has(event)) listeners.set(event, new Set());
  listeners.get(event).add(fn);
}

export function emit(event, data) {
  for (const fn of listeners.get(event) || []) {
    try { fn(data); } catch (err) { console.error(err); }
  }
}

const clone = (v) => JSON.parse(JSON.stringify(v));
const arr = (v) => (Array.isArray(v) ? v : []);

// Go encodes empty slices as null; use [] everywhere so that "unchanged"
// compares equal after an edit round-trip.
export function normalize(cfg) {
  const c = clone(cfg || {});
  c.expected_countries = arr(c.expected_countries);
  c.firewall = c.firewall || {};
  c.jail = c.jail || {};
  c.jail.allow_local_ports = arr(c.jail.allow_local_ports);
  c.ui = c.ui || {};
  c.log = c.log || {};
  c.geo = c.geo || {};
  c.egress = c.egress || {};
  c.egress.providers = arr(c.egress.providers);
  c.rules = arr(c.rules).map((r) => ({
    ...r,
    countries: arr(r.countries),
    apps: arr(r.apps),
    match: arr(r.match),
    files: arr(r.files),
  }));
  return c;
}

export function isDirty() {
  return !!state.draft && JSON.stringify(state.draft) !== JSON.stringify(state.config);
}

// Call after mutating state.draft.
export function touch(what = 'draft') {
  emit('draft', what);
}

export async function loadConfig() {
  const cfg = normalize(await api('GET', '/api/config'));
  // Re-rendering an unchanged config would only steal focus.
  if (state.config && !isDirty() && JSON.stringify(cfg) === JSON.stringify(state.config)) return;
  state.config = cfg;
  state.draft = clone(cfg);
  state.errors = [];
  emit('config');
}

export function discard() {
  state.draft = clone(state.config);
  state.errors = [];
  emit('config');
}

// Settings that the daemon reads only at startup.
const RESTART_KEYS = [
  ['listen', 'адрес прокси'],
  ['system_proxy', 'системный прокси'],
  ['firewall', 'системный перехват'],
  ['ui', 'адрес панели'],
  ['egress', 'определение внешнего IP'],
  ['geo.mmdb', 'офлайн-база стран'],
  ['log.file', 'файл журнала'],
  ['log.level', 'подробность консоли'],
  ['log.max_size_mb', 'размер журнала'],
];

const pick = (obj, path) => path.split('.').reduce((o, k) => (o == null ? o : o[k]), obj);

export function restartNeeded(before, after) {
  return RESTART_KEYS
    .filter(([k]) => JSON.stringify(pick(before, k)) !== JSON.stringify(pick(after, k)))
    .map(([, label]) => label);
}

// Returns {ok: true, restart: [...]} or {ok: false} with state.errors filled.
export async function save() {
  if (state.saving) return { ok: false };
  state.saving = true;
  emit('saving', true);
  const before = state.config;
  try {
    const saved = normalize(await api('PUT', '/api/config', state.draft));
    state.config = saved;
    state.draft = clone(saved);
    state.errors = [];
    emit('config');
    return { ok: true, restart: restartNeeded(before, saved) };
  } catch (err) {
    if (err instanceof ApiError && err.status === 400) {
      state.errors = configErrors(err.body);
    } else {
      state.errors = [{ text: `Не удалось сохранить: ${err.message}`, original: err.message, rule: -1, field: '' }];
    }
    emit('errors');
    return { ok: false };
  } finally {
    state.saving = false;
    emit('saving', false);
  }
}

// Errors that belong to the rule at index i of the draft. The server reports
// "rules[i] (name)", so after a reorder the name is used to find the rule.
export function ruleErrors(i) {
  const rule = state.draft && state.draft.rules[i];
  if (!rule) return [];
  return state.errors.filter((e) => {
    if (e.rule < 0) return false;
    const atIndex = state.draft.rules[e.rule];
    if (atIndex && atIndex.name === e.ruleName) return e.rule === i;
    return rule.name === e.ruleName;
  });
}

export function dropRuleErrors(name) {
  state.errors = state.errors.filter((e) => e.ruleName !== name);
  emit('errors');
}

export async function refreshStatus() {
  try {
    state.status = await api('GET', '/api/status');
    state.statusError = null;
  } catch (err) {
    state.statusError = err;
  }
  emit('status');
}
