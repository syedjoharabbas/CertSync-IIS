(() => {
"use strict";

const MASK = "********";
const MIN_PASSWORD = 12;
const MAX_FILE = 10 * 1024 * 1024;
const MAX_UPLOAD = 28 * 1024 * 1024;
const LETSENCRYPT = "https://acme-v02.api.letsencrypt.org/directory";
const LE_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory";

const SVG_NS = "http://www.w3.org/2000/svg";
const SVG_TAGS = new Set(["svg", "path", "circle", "rect"]);
const BLOCKED = new Set(["style", "srcdoc", "src", "action", "formaction", "innerhtml", "outerhtml"]);

function h(tag, props, ...kids) {
  const list = [];
  const used = new Set();
  const add = (kid, base) => {
    let k = kid && kid.props && kid.props.key !== undefined ? `${base}$${kid.props.key}` : base;
    if (kid === null || kid === undefined || kid === false || kid === true || kid === "") return;
    if (Array.isArray(kid)) {
      kid.forEach((x, i) => add(x, x && x.props && x.props.key !== undefined ? base : `${base}.${i}`));
      return;
    }
    while (used.has(k)) k += "'";
    used.add(k);
    list.push({ k, vn: typeof kid === "object" ? kid : { text: String(kid) } });
  };
  kids.forEach((kid, i) => add(kid, String(i)));
  return { tag, props: props || {}, kids: list };
}

function setProp(el, name, val, old) {
  if (name === "key") return;
  if (name.startsWith("on")) {
    el[name] = typeof val === "function" ? val : null;
    return;
  }
  if (name === "checked") {
    if (el.checked !== !!val) el.checked = !!val;
    return;
  }
  if (name === "value") {
    const text = val === null || val === undefined ? "" : String(val);
    if ((val !== old || el.tagName === "SELECT") && el.value !== text) el.value = text;
    return;
  }
  if (BLOCKED.has(name.toLowerCase()) || (name === "href" && val && !String(val).startsWith("#"))) throw new Error(`attribute ${name} is not allowed`);
  if (val === null || val === undefined || val === false) el.removeAttribute(name);
  else {
    const text = val === true ? "" : String(val);
    if (el.getAttribute(name) !== text) el.setAttribute(name, text);
  }
}

function create(vn) {
  if (vn.tag === undefined) return document.createTextNode(vn.text);
  const el = SVG_TAGS.has(vn.tag) ? document.createElementNS(SVG_NS, vn.tag) : document.createElement(vn.tag);
  patchKids(el, vn.kids);
  for (const name of Object.keys(vn.props)) if (name !== "value") setProp(el, name, vn.props[name]);
  if ("value" in vn.props) setProp(el, "value", vn.props.value, null);
  return el;
}

function patch(el, old, vn) {
  if (vn.tag === undefined) {
    if (el.data !== vn.text) el.data = vn.text;
    return;
  }
  patchKids(el, vn.kids);
  for (const name of Object.keys(old.props)) if (!(name in vn.props)) setProp(el, name, null, old.props[name]);
  for (const name of Object.keys(vn.props)) setProp(el, name, vn.props[name], old.props[name]);
}

function patchKids(el, kids) {
  const old = new Map((el.kids_ || []).map((e) => [e.k, e]));
  const next = kids.map(({ k, vn }) => {
    const e = old.get(k);
    if (!e || e.vn.tag !== vn.tag) return { k, vn, node: null };
    old.delete(k);
    patch(e.node, e.vn, vn);
    return { k, vn, node: e.node };
  });
  for (const e of old.values()) {
    if (e.node.tagName === "DIALOG" && e.node.open) e.node.close();
    e.node.remove();
  }
  let cursor = el.firstChild;
  for (const e of next) {
    if (!e.node) {
      e.node = create(e.vn);
      el.insertBefore(e.node, cursor);
    } else if (e.node === cursor) cursor = cursor.nextSibling;
    else el.insertBefore(e.node, cursor);
  }
  el.kids_ = next;
}

function gearPath() {
  const p = [];
  for (let i = 0; i < 8; i++) {
    const a = (i * Math.PI) / 4;
    for (const [da, r] of [[-0.24, 6.7], [-0.15, 9], [0.15, 9], [0.24, 6.7]]) p.push(`${(12 + r * Math.cos(a + da)).toFixed(2)} ${(12 + r * Math.sin(a + da)).toFixed(2)}`);
  }
  return `M${p.join("L")}Z`;
}

const ICONS = {
  home: ["M4 11l8-7 8 7", "M6 9.5V20h4v-6h4v6h4V9.5"],
  cert: ["M13 17H4V5h16v6", "M7 9h8", "M7 12.5h4", "M17 13a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5", "M15.5 17.7V22l1.5-1 1.5 1v-4.3"],
  inbox: ["M3 6h18v12H3z", "M3.5 6.5L12 13l8.5-6.5"],
  server: ["M3 5h18v12H3z", "M12 17v3", "M8 20h8"],
  alert: ["M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z", "M10 20.5h4"],
  history: ["M4 5v4h4", "M4.6 9A8 8 0 1 1 4 12.5", "M12 8v4.5l3 2"],
  settings: [gearPath(), "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6"],
  sync: ["M19.5 5v4h-4", "M4.5 19v-4h4", "M19 9a7.5 7.5 0 0 0-13.6-1.2", "M5 15a7.5 7.5 0 0 0 13.6 1.2"],
  scan: ["M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13", "M15.5 15.5L20 20"],
  add: ["M12 5v14", "M5 12h14"],
  check: ["M5 12.5l4.5 4.5L19 7"],
  warning: ["M12 4l9 16H3z", "M12 10v4.5", "M12 17.2v.1"],
  shield: ["M12 3c2.5 1.8 5 2.6 8 2.8V11c0 5-3.2 8.4-8 10-4.8-1.6-8-5-8-10V5.8C7 5.6 9.5 4.8 12 3z"],
  upload: ["M12 16V4", "M7.5 8.5L12 4l4.5 4.5", "M4 16v4h16v-4"],
  refresh: ["M19.5 5v4.5H15", "M19 9.5A7.5 7.5 0 1 0 19.5 13"],
  down: ["M6 9l6 6 6-6"],
  sun: ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8", "M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"],
  moon: ["M19.5 14.5A8 8 0 0 1 9.5 4.5a8 8 0 1 0 10 10z"],
  close: ["M6 6l12 12", "M18 6L6 18"],
  globe: ["M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17", "M3.5 12h17", "M12 3.5c3 2.5 3.6 5.5 3.6 8.5s-.6 6-3.6 8.5c-3-2.5-3.6-5.5-3.6-8.5S9 6 12 3.5"],
  left: ["M15 5l-7 7 7 7"],
  right: ["M9 5l7 7-7 7"],
  user: ["M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8", "M4.5 20.5c.8-4 3.8-6 7.5-6s6.7 2 7.5 6"],
  menu: ["M4 7h16", "M4 12h16", "M4 17h16"],
};

const icon = (name) => h("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true", focusable: "false" }, ICONS[name].map((d) => h("path", { d })));

const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const ci = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
const listed = (list, name) => (list || []).some((x) => ci(x, name));
const sentence = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");
const clip = (s, n) => (s.length > n ? `${s.slice(0, n).trimEnd()}…` : s);
const days = (n) => (n === 1 ? "1 day" : `${n} days`);
const daysLeft = (notAfter, now) => Math.floor((notAfter - now) / 86400);
const label = (server) => server.name || server.host;
const splitList = (s) => s.split(/[\s,]+/).filter(Boolean);
const byName = (a, b) => (a.toLowerCase() < b.toLowerCase() ? -1 : a.toLowerCase() > b.toLowerCase() ? 1 : 0);

function setListed(list, name, on) {
  const rest = list.filter((x) => !ci(x, name));
  if (on) rest.push(name);
  return rest;
}

function localTime(ts, withTime) {
  if (!(ts > 0)) return "—";
  const d = new Date(ts * 1000);
  const p = (n, w = 2) => String(n).padStart(w, "0");
  const date = `${p(d.getFullYear(), 4)}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  return withTime ? `${date} ${p(d.getHours())}:${p(d.getMinutes())}` : date;
}

function relative(ts, now) {
  if (!(ts > 0)) return "never";
  const d = now - ts;
  const a = Math.abs(d);
  const t = a < 60 ? `${a}s` : a < 3600 ? `${Math.floor(a / 60)}m` : a < 86400 ? `${Math.floor(a / 3600)}h` : `${Math.floor(a / 86400)}d`;
  return d >= 0 ? `${t} ago` : `in ${t}`;
}

const freshUi = () => ({
  dashServer: null,
  strip: { overflow: false, atStart: true, atEnd: true },
  certQuery: "",
  certFilter: "all",
  alertFilter: "open",
  uploadPw: "",
  csr: { common_name: "", sans: "", organization: "", org_unit: "", locality: "", state: "", country: "", key_type: "rsa2048" },
  openServers: {},
  endpoint: { host: "", port: 443, sni: "" },
  edits: {},
  drafts: {},
  acme: null,
  busy: "",
  saving: false,
  dialogs: [],
  pop: null,
  drawer: false,
  dragging: false,
});

const app = {
  screen: "loading",
  error: "",
  session: null,
  user: null,
  lastUser: null,
  route: { page: "dashboard", sub: "" },
  state: null,
  stateAt: 0,
  connected: true,
  cfg: null,
  inbox: null,
  requests: null,
  users: null,
  audit: null,
  auditError: "",
  gate: { code: "", user: "", password: "", repeat: "", error: "", busy: false, note: "" },
  theme: "system",
};
let ui = freshUi();
let toasts = [];
let nextId = 1;
let focusNext = null;

const canEdit = () => !!app.user && !app.user.read_only;
const isLinux = () => !!app.state && app.state.platform === "linux";
const helpers = () => (app.cfg && app.cfg.helpers) || [];
const serverNow = () => (app.state ? app.state.now + Math.floor((performance.now() - app.stateAt) / 1000) : Math.floor(Date.now() / 1000));

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

const readable = (text) => (/^[a-z]+[ ,;:]/.test(text) ? sentence(text) : text);

async function api(method, path, body, opts) {
  const init = { method, credentials: "same-origin", cache: "no-store", headers: {} };
  if (method !== "GET") {
    init.headers = { "Content-Type": "application/json", "X-CertSync": "1" };
    init.body = JSON.stringify(body === undefined ? {} : body);
  }
  let resp;
  try {
    resp = await fetch(path, init);
  } catch {
    throw new ApiError("CertSync is not reachable. Check that it's running and that you're on the right network.", 0);
  }
  let data;
  try {
    data = await resp.json();
  } catch {
    data = undefined;
  }
  if (resp.ok && data !== undefined) return data;
  const message = data && typeof data.error === "string" && data.error ? readable(data.error) : resp.ok ? "CertSync sent an unexpected answer." : `CertSync answered with an error (HTTP ${resp.status}).`;
  if (resp.status === 401 && !(opts && opts.auth)) sessionEnded();
  if (resp.status === 403 && app.screen === "main") refreshUser();
  throw new ApiError(message, resp.status);
}

function sessionEnded() {
  if (app.screen !== "main") return;
  app.screen = "login";
  app.lastUser = app.user && app.user.name;
  app.user = null;
  app.gate = { ...app.gate, user: app.lastUser || "", password: "", repeat: "", code: "", error: "", busy: false, note: "Your session has ended. Sign in again to continue." };
  focusNext = "#g-pass";
  render();
}

async function refreshUser() {
  const session = await api("GET", "/api/session", undefined, { auth: true }).catch(() => null);
  if (!session || !session.user || app.screen !== "main") return;
  Object.assign(app.user, session.user);
  render();
}

function toast(text, error) {
  if (toasts.some((t) => t.text === text && t.error === !!error)) return;
  const t = { id: nextId++, text, error: !!error, at: performance.now() };
  toasts.push(t);
  if (!error) holdToast(t, 4000);
  render();
}

function holdToast(t, ms) {
  clearTimeout(t.timer);
  t.timer = setTimeout(() => (document.querySelector(`[data-toast="${t.id}"]:hover`) ? holdToast(t, 1500) : dropToast(t)), ms);
}

function dropToast(t) {
  clearTimeout(t.timer);
  toasts = toasts.filter((x) => x !== t);
  render();
}

function report(e) {
  if (e instanceof ApiError && e.status === 401) return;
  toast(e.message || String(e), true);
}

async function attempt(run) {
  try {
    return await run();
  } catch (e) {
    report(e);
    return undefined;
  }
}

async function copyText(text, done) {
  let ok = false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = false;
    }
  }
  if (!ok) {
    const back = document.activeElement;
    const open = document.querySelectorAll("dialog[open]");
    const area = document.createElement("textarea");
    area.className = "vh";
    area.readOnly = true;
    area.value = text;
    (open[open.length - 1] || document.body).appendChild(area);
    area.select();
    ok = document.execCommand("copy");
    area.remove();
    if (back && back.isConnected) back.focus({ preventScroll: true });
  }
  toast(ok ? done : "The browser didn't allow copying. Select the text and copy it yourself.", !ok);
}

let pollTimer = 0;
let polling = false;
let pollAgain = false;

async function poll() {
  clearTimeout(pollTimer);
  if (app.screen !== "main" || document.hidden) return;
  if (polling) {
    pollAgain = true;
    return;
  }
  polling = true;
  const user = app.user;
  try {
    const s = await api("GET", "/api/state");
    if (app.user === user) {
      app.state = s;
      app.stateAt = performance.now();
      app.connected = true;
    }
  } catch (e) {
    if (e.status !== 401) app.connected = false;
  }
  polling = false;
  if (pollAgain) {
    pollAgain = false;
    poll();
  } else if (app.screen === "main") pollTimer = setTimeout(poll, 3000);
  render();
}

const loadConfig = () =>
  attempt(async () => {
    app.cfg = await api("GET", "/api/config");
    render();
  });

const loadInbox = () =>
  attempt(async () => {
    [app.inbox, app.requests] = await Promise.all([api("GET", "/api/inbox"), api("GET", "/api/requests")]);
    render();
  });

const loadUsers = () =>
  attempt(async () => {
    app.users = await api("GET", "/api/users");
    render();
  });

async function loadAudit() {
  try {
    app.audit = await api("GET", "/api/audit");
    app.auditError = "";
  } catch (e) {
    if (e.status === 401) return;
    app.auditError = e.message;
  }
  render();
}

// Starts from the newest configuration so that edits made elsewhere are kept.
async function changeConfig(change, done) {
  const cfg = await api("GET", "/api/config");
  change(cfg);
  const saved = await api("PUT", "/api/config", cfg);
  app.cfg = saved.config;
  toast(done);
  if (saved.restart_required) toast("Restart CertSync for the new address or access settings to apply.");
  poll();
  render();
}

function post(path, body, done) {
  return attempt(async () => {
    await api("POST", path, body);
    toast(done);
    poll();
    return true;
  });
}

const PAGES = ["dashboard", "certificates", "inbox", "servers", "alerts", "activity", "settings"];

function readRoute() {
  const [page, sub] = location.hash.replace(/^#\/?/, "").split("/");
  return PAGES.includes(page) ? { page, sub: sub || "" } : { page: "dashboard", sub: "" };
}

function go(page, sub) {
  const hash = `#/${page}${sub ? `/${sub}` : ""}`;
  if (location.hash === hash) onRoute();
  else location.hash = hash;
}

function loadPage() {
  const { page, sub } = app.route;
  if (page === "inbox") loadInbox();
  if (page === "servers" || page === "settings") loadConfig();
  if (page === "settings" && canEdit()) loadUsers();
  if (page === "activity" && sub === "who") loadAudit();
}

function onRoute() {
  const before = app.route;
  app.route = readRoute();
  ui.pop = null;
  ui.drawer = false;
  if (app.screen !== "main") return;
  loadPage();
  if (before.page !== app.route.page) {
    window.scrollTo(0, 0);
    toasts = toasts.filter((t) => !t.error || performance.now() - t.at < 5000);
    if (!ui.dialogs.length) focusNext = "main h1";
  }
  if (app.route.page === "settings" && app.route.sub) focusNext = `#sec-${CSS.escape(app.route.sub)}`;
  render();
}

function openDialog(d) {
  d.id = nextId++;
  ui.dialogs.push(d);
  ui.pop = null;
  ui.drawer = false;
  render();
  return d;
}

const isOpen = (d) => ui.dialogs.includes(d);

function closeDialog(d) {
  ui.dialogs = ui.dialogs.filter((x) => x !== d);
  render();
}

function confirmThen(title, text, action, run, danger = true) {
  openDialog({ kind: "confirm", title, text, action, run, danger });
}

function togglePop(e, pop) {
  if (ui.pop && ui.pop.key === pop.key) {
    ui.pop = null;
  } else {
    ui.pop = { ...pop, anchor: e.currentTarget };
    focusNext = ".pop";
  }
  render();
}

function closePop(refocus) {
  if (!ui.pop) return;
  const { anchor } = ui.pop;
  ui.pop = null;
  render();
  if (refocus && anchor.isConnected) anchor.focus();
}

const darkQuery = matchMedia("(prefers-color-scheme: dark)");
const railQuery = matchMedia("(min-width: 640px) and (max-width: 999px)");

function applyTheme() {
  const dark = app.theme === "dark" || (app.theme === "system" && darkQuery.matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

function setTheme(theme) {
  app.theme = theme;
  try {
    localStorage.setItem("certsync-theme", theme);
  } catch {
    /* private windows can refuse storage */
  }
  applyTheme();
  render();
}

try {
  const saved = localStorage.getItem("certsync-theme");
  if (saved === "light" || saved === "dark") app.theme = saved;
} catch {
  app.theme = "system";
}
applyTheme();

const meta = (...kids) => h("span", { class: "meta" }, ...kids);
const hint = (...kids) => h("p", { class: "meta" }, ...kids);
const empty = (text) => h("p", { class: "empty" }, sentence(text));
const spinner = (text) => h("div", { class: "inline ink2" }, h("span", { class: "spin", "aria-hidden": "true" }), text);

function btn(text, onclick, o = {}) {
  return h(
    "button",
    { type: o.type || "button", class: `btn ${o.cls || ""}`.trim(), onclick, disabled: !!o.disabled, title: o.title, key: o.key, "aria-label": o.aria, "aria-expanded": o.expanded, "aria-haspopup": o.popup, "data-focus": o.focus },
    o.icon && icon(o.icon),
    h("span", { class: "lbl" }, text),
    o.after && icon(o.after),
  );
}

const TONES = {
  ok: "t-ok", ready: "t-ok", verified: "t-ok", applied: "t-ok", healthy: "t-ok", running: "t-ok", resolved: "t-ok",
  warning: "t-warn", "needs-key": "t-warn", "rolled-back": "t-warn", "auto-rolled-back": "t-warn", held: "t-warn",
  critical: "t-crit", expired: "t-crit", error: "t-crit", failed: "t-crit", missing: "t-crit",
  info: "t-accent", chain: "t-accent",
};

function badge(text, status) {
  const tone = Object.hasOwn(TONES, status) ? TONES[status] : null;
  return h("span", { class: `badge ${tone || "ink2"}` }, h("span", { class: `dot ${tone ? "" : "t-muted"}`, "aria-hidden": "true" }), text === "ok" ? "OK" : sentence(text));
}

function thumb(value, n) {
  if (!value) return meta("none");
  return h("button", { type: "button", class: "link mono", title: `${value}\nClick to copy`, "aria-label": `Copy thumbprint ${value}`, onclick: () => copyText(value, "Thumbprint copied") }, clip(value, n));
}

function input(o) {
  return h("input", {
    id: o.id,
    type: o.type || "text",
    class: `input ${o.cls || ""}`.trim(),
    value: o.value,
    placeholder: o.placeholder,
    autocomplete: o.autocomplete || "off",
    autocapitalize: "off",
    spellcheck: "false",
    maxlength: o.maxlength,
    readonly: o.readonly,
    disabled: o.disabled,
    "aria-label": o.aria,
    "aria-describedby": o.describedby,
    "data-focus": o.focus,
    oninput: (e) => {
      o.set(e.target.value);
      render();
    },
    onchange: o.onchange,
    onkeydown: o.onkeydown,
  });
}

function secretInput(o) {
  return h("input", {
    id: o.id,
    type: "password",
    class: `input ${o.cls || ""}`.trim(),
    value: o.value,
    placeholder: o.placeholder,
    autocomplete: "new-password",
    "data-1p-ignore": "",
    "data-lpignore": "true",
    disabled: o.disabled,
    onfocus: (e) => e.target.value === MASK && e.target.select(),
    oninput: (e) => {
      if (o.value === MASK) e.target.value = e.target.value.replace(/\*/g, "");
      o.set(e.target.value);
      render();
    },
    onchange: o.onchange,
  });
}

function numInput(o) {
  const blank = o.blank !== undefined;
  const shown = blank && o.value === o.blank ? "" : String(o.value);
  const parse = (text) => (/^\d+$/.test(text.trim()) ? Number(text) : null);
  return h("input", {
    id: o.id,
    type: "number",
    inputmode: "numeric",
    class: "input num",
    min: String(o.min),
    max: String(o.max),
    step: "1",
    value: shown,
    placeholder: o.placeholder,
    disabled: o.disabled,
    "aria-label": o.aria,
    autocomplete: "off",
    oninput: (e) => {
      const n = parse(e.target.value);
      if (n !== null && n >= o.min && n <= o.max) o.set(n);
      else if (blank && e.target.value === "") o.set(o.blank);
      render();
    },
    onchange: (e) => {
      const n = parse(e.target.value);
      let v = n === null ? o.value : Math.min(o.max, Math.max(o.min, n));
      if (n === null && blank) v = o.blank;
      e.target.value = blank && v === o.blank ? "" : String(v);
      o.set(v);
      render();
    },
  });
}

function check(text, value, set, o = {}) {
  return h(
    "label",
    { class: "check", key: o.key, title: o.title },
    h("input", {
      type: o.radio ? "radio" : "checkbox",
      name: o.radio,
      checked: !!value,
      disabled: !!o.disabled,
      onchange: (e) => {
        set(e.target.checked);
        render();
      },
    }),
    h("span", { class: o.strong && "strong" }, text),
  );
}

function select(o) {
  return h(
    "select",
    {
      id: o.id,
      class: `input ${o.cls || "w-m"}`,
      value: o.value,
      onchange: (e) => {
        o.set(e.target.value);
        render();
      },
    },
    o.options.map(([v, text]) => h("option", { key: v, value: v }, text)),
  );
}

function segmented(name, aria, value, options, set) {
  return h(
    "div",
    { class: "seg", role: "radiogroup", "aria-label": aria },
    options.map(([v, text]) =>
      h(
        "label",
        { key: v },
        h("input", {
          type: "radio",
          name,
          checked: v === value,
          onchange: () => {
            set(v);
            render();
          },
        }),
        h("span", { "data-text": text }, text),
      ),
    ),
  );
}

const row = (id, text, ...ctl) => h("div", { class: "row" }, h("div", { class: "lab" }, id ? h("label", { for: id }, text) : text), h("div", { class: "ctl" }, ...ctl));
const field = (id, text, ctl) => h("div", { class: "field" }, h("label", { for: id }, text), ctl);

function table(cls, caption, heads, rows) {
  return h(
    "div",
    { class: "table-wrap" },
    h(
      "table",
      { class: `t ${cls}`, role: "table" },
      h("caption", { class: "vh" }, caption),
      h("thead", { role: "rowgroup" }, h("tr", { role: "row" }, heads.map((t) => h("th", { scope: "col", role: "columnheader" }, t || h("span", { class: "vh" }, "Actions"))))),
      h(
        "tbody",
        { role: "rowgroup" },
        rows.map((r) =>
          h(
            "tr",
            { key: r.key, role: "row" },
            r.cells.map((c, i) => h("td", { role: "cell", class: heads[i] ? (c === "" || c === null ? "none" : null) : c ? "bare" : "none", "data-label": heads[i] }, c)),
          ),
        ),
      ),
    ),
  );
}

function pageHead(title, sub, ...actions) {
  return [
    h("div", { class: "head" }, h("h1", { tabindex: "-1" }, title), actions.length > 0 && h("div", { class: "inline" }, ...actions)),
    sub && h("p", { class: "head-sub" }, sub),
    h("div", { class: "head-gap" }),
  ];
}

const section = (title, sub, id) => h("div", { class: "section" }, h("h2", { id: id && `sec-${id}`, tabindex: id && "-1" }, title), sub && hint(sub));

const RANK = { missing: 0, expired: 1, critical: 2, warning: 3, ok: 4, other: 5, unmonitored: 6 };
const RANK_TONE = ["t-crit", "t-crit", "t-crit", "t-warn", "t-ok", "t-muted", "t-muted"];
const MAX_ROWS = 6;

const rankOf = (health) => (["expired", "critical", "warning", "ok"].includes(health) ? RANK[health] : RANK.other);
const timeLeft = (c) => (c.days_left < 0 ? "expired" : `${c.days_left}d`);
const certNames = (c) => (c.dns_names && c.dns_names.length ? c.dns_names.join(", ") : c.subject);

function bindingAddress(server, b) {
  if (b.names && b.names.length) return b.names.join(", ");
  if (server.kind === "ssh") return b.binding;
  let ipPort = b.binding;
  while (b.host && ipPort.endsWith(b.host)) ipPort = ipPort.slice(0, -b.host.length);
  ipPort = ipPort.replace(/:+$/, "");
  const at = ipPort.lastIndexOf(":");
  if (at < 0) return ipPort;
  const ip = ipPort.slice(0, at);
  const port = ipPort.slice(at + 1);
  if (b.host) return port === "443" ? b.host : `${b.host}:${port}`;
  return ip === "*" ? `Any name on port ${port}` : ipPort;
}

function compareSites(a, b) {
  const until = (s) => (s.cert ? s.cert.not_after : 0);
  return a.rank - b.rank || until(a) - until(b) || byName(a.name, b.name);
}

function sharedSuffix(sites) {
  if (sites.length < 2) return null;
  const rest = (name) => (name.indexOf(".") > 0 ? name.slice(name.indexOf(".") + 1) : null);
  const suffix = rest(sites[0].name);
  return suffix && suffix.includes(".") && sites.every((s) => rest(s.name) === suffix) ? suffix : null;
}

function serverGroup(server, certs) {
  const sites = [];
  for (const b of server.bindings) {
    const address = bindingAddress(server, b);
    const seen = sites.find((s) => ci(s.name, b.site) && ci(s.thumbprint, b.thumbprint));
    if (seen) {
      seen.addresses.push(address);
      continue;
    }
    const cert = certs.find((c) => c.kind === "binding" && c.server === server.name && ci(c.thumbprint, b.thumbprint)) || null;
    let rank, left, note;
    if (b.ccs) [rank, left, note] = [RANK.other, "CCS", "Uses the Centralized Certificate Store"];
    else if (!b.thumbprint) [rank, left, note] = [RANK.missing, "none", "No certificate is assigned"];
    else if (cert && cert.not_after === 0) [rank, left, note] = [RANK.missing, "missing", "Its certificate is not in the store"];
    else if (cert) [rank, left, note] = [rankOf(cert.health), timeLeft(cert), ""];
    else [rank, left, note] = [RANK.other, "—", ""];
    if (listed(server.unmonitored_sites, b.site)) [rank, note] = [RANK.unmonitored, "Not monitored"];
    sites.push({ name: b.site, addresses: [address], rank, left, note, thumbprint: b.thumbprint, cert });
  }
  sites.sort(compareSites);
  const suffix = server.kind === "npm" ? sharedSuffix(sites) : null;
  if (suffix) for (const s of sites) s.name = s.name.slice(0, -suffix.length - 1);
  const detail = { npm: "Nginx Proxy Manager", ssh: "SSH" }[server.kind] || "IIS";
  return { title: server.name, detail, down: server.status === "error", error: server.error, sites };
}

function endpointGroup(s) {
  const sites = s.endpoints.map((e) => {
    const text = `${e.host}:${e.port}`;
    const cert = (e.ok && s.certs.find((c) => c.kind === "endpoint" && c.server === text)) || null;
    return {
      name: e.port === 443 ? e.host : text,
      addresses: [text],
      rank: cert ? rankOf(cert.health) : RANK.warning,
      left: cert ? timeLeft(cert) : "failed",
      note: e.error || "",
      thumbprint: cert ? cert.thumbprint : "",
      cert,
    };
  });
  sites.sort(compareSites);
  return { title: "TLS endpoints", detail: "Network checks", down: false, error: "", sites };
}

const countWhere = (g, test) => g.sites.filter(test).length;

function compareGroups(a, b) {
  const problems = (g) => countWhere(g, (s) => s.rank <= RANK.critical);
  const warnings = (g) => countWhere(g, (s) => s.rank === RANK.warning);
  return problems(b) - problems(a) || b.down - a.down || warnings(b) - warnings(a) || b.sites.length - a.sites.length;
}

function pillState(sites, down) {
  const bad = sites.filter((s) => s.rank <= RANK.critical).length;
  const all = sites.filter((s) => s.rank <= RANK.warning).length;
  if (all) return [`${all} need${all === 1 ? "s" : ""} attention`, bad ? "t-crit" : "t-warn"];
  if (down) return [down === 1 ? "Unreachable" : `${down} unreachable`, "t-warn"];
  return sites.every((s) => s.rank >= RANK.other) ? ["Not monitored", "t-muted"] : ["All healthy", "t-ok"];
}

function pill(key, title, detail, total, [text, tone], on, pick) {
  return h(
    "button",
    { key, type: "button", class: "pill", title, "aria-pressed": String(on), onclick: pick },
    h("span", { class: "pill-top" }, h("span", { class: `dot ${tone}`, "aria-hidden": "true" }), h("span", { class: "strong cut" }, title), h("span", { class: "pill-n" }, total)),
    h("span", { class: "meta cut" }, detail),
    h("span", { class: `small cut ${tone}` }, text),
  );
}

function measureStrip() {
  const el = document.querySelector(".pills");
  if (!el) return;
  const strip = { overflow: el.scrollWidth > el.clientWidth + 2, atStart: el.scrollLeft < 2, atEnd: el.scrollLeft + el.clientWidth > el.scrollWidth - 2 };
  if (same(strip, ui.strip)) return;
  ui.strip = strip;
  render();
}

function scrollStrip(step) {
  const el = document.querySelector(".pills");
  const smooth = !matchMedia("(prefers-reduced-motion: reduce)").matches;
  el.scrollBy({ left: step * el.clientWidth * 0.8, behavior: smooth ? "smooth" : "auto" });
}

function strip(groups) {
  const pick = (title) => () => {
    ui.dashServer = title;
    render();
  };
  const arrow = (glyph, name, step, off) =>
    h("button", { type: "button", class: "icon-btn", hidden: !ui.strip.overflow, disabled: off, "aria-label": name, onclick: () => scrollStrip(step) }, icon(glyph));
  const every = groups.flatMap((g) => g.sites);
  return h(
    "div",
    { class: "strip" },
    arrow("left", "Previous servers", -1, ui.strip.atStart),
    h(
      "div",
      { class: "pills", role: "group", "aria-label": "Servers", onscroll: measureStrip },
      pill("all", "All servers", `${groups.length} in total`, every.length, pillState(every, groups.filter((g) => g.down).length), ui.dashServer === null, pick(null)),
      groups.map((g) => pill(g.title, g.title, g.detail, g.sites.length, pillState(g.sites, g.down ? 1 : 0), ui.dashServer === g.title, pick(g.title))),
    ),
    arrow("right", "More servers", 1, ui.strip.atEnd),
  );
}

function lineTwo(site, server) {
  const more = site.addresses.length > 1 ? ` +${site.addresses.length - 1}` : "";
  return `${server ? `${server} · ` : ""}${site.addresses[0] || ""}${more}`;
}

const siteKey = (g, s) => JSON.stringify([g.title, s.name, s.thumbprint, s.addresses]);

function sitePop(g, s) {
  const key = siteKey(g, s);
  return { onclick: (e) => togglePop(e, { key, kind: "site", site: s }), expanded: String(!!ui.pop && ui.pop.key === key) };
}

function tiles(items, withServer) {
  return h(
    "div",
    { class: "tiles" },
    items.map(([g, s]) => {
      const pop = sitePop(g, s);
      const tone = RANK_TONE[s.rank];
      return h(
        "button",
        { key: siteKey(g, s), type: "button", class: "tile", onclick: pop.onclick, "aria-expanded": pop.expanded, "aria-label": `${s.name} on ${g.title}, ${s.left}` },
        h("span", { class: `dot ${tone}` }),
        h(
          "span",
          { class: "stack-s" },
          h("span", { class: "tile-1" }, h("span", { class: `strong cut ${s.rank >= RANK.other ? "t-muted" : ""}` }, s.name), h("span", { class: `small ${s.rank <= RANK.warning ? tone : "t-muted"}` }, s.left)),
          h("span", { class: "meta cut" }, lineTwo(s, withServer && g.title)),
        ),
      );
    }),
  );
}

function alertRow(key, tone, top, bottom, right, button) {
  return h(
    "div",
    { key, class: `alert ${tone}` },
    h("span", { class: "dot", "aria-hidden": "true" }),
    h("div", { class: "txt" }, h("div", { class: "strong cut", title: top }, top), h("div", { class: "meta cut", title: bottom }, bottom)),
    right && h("div", { class: "when" }, h("div", { class: "strong" }, right[0]), h("div", { class: "meta" }, right[1])),
    button,
  );
}

const groupHead = (text, n, extra) => h("div", { class: "group-head" }, h("h2", null, text, " ", h("span", { class: "n" }, n)), extra && meta(extra));

function runsText(s) {
  const part = (name, run) => (run ? `Last ${name} ${relative(run.finished, s.now)}${run.dry_run ? " (dry run)" : ""}` : `No ${name} yet`);
  return `${part("scan", s.last_scan)} · ${part("sync", s.last_sync)}`;
}

function runErrors(s) {
  const onCards = s.servers.map((x) => x.error);
  return [["Scan", s.last_scan], ["Sync", s.last_sync]].map(([name, run]) => {
    if (!run) return null;
    const errors = run.errors.filter((e) => !onCards.includes(e));
    return h(
      "div",
      { class: "run-errors small t-crit wrap" },
      errors.slice(0, 3).map((e) => h("p", null, `${name}: ${e}`)),
      errors.length > 3 && hint(`and ${errors.length - 3} more in Activity`),
      !run.ok && !run.errors.length && h("p", null, `${name}: ${run.message}. See Activity.`),
    );
  });
}

function attentionRow(g, s) {
  const bottom = [lineTwo(s), s.cert && certNames(s.cert), s.note].filter(Boolean).join(" · ");
  const c = s.cert;
  const right = c && c.not_after > 0 ? [c.days_left < 0 ? `Expired ${days(-c.days_left)} ago` : `${days(c.days_left)} left`, localTime(c.not_after)] : [sentence(s.left), ""];
  const pop = sitePop(g, s);
  const view = h("button", { type: "button", class: "btn sm", onclick: pop.onclick, "aria-expanded": pop.expanded, "aria-label": `View ${s.name} on ${g.title}` }, "View");
  return alertRow(siteKey(g, s), RANK_TONE[s.rank], `${s.name} on ${g.title}`, bottom, right, view);
}

function pageDashboard(s) {
  const messages = [s.last_scan, s.last_sync].filter(Boolean).map((r) => r.message);
  const head = pageHead("Dashboard", "", h("span", { class: "t-muted", title: messages.join("\n") }, runsText(s)));
  if (!s.servers.length && !s.endpoints.length) return [head, empty(canEdit() ? "No servers yet. Add one on the Servers page, then press Scan." : "No servers yet.")];

  const every = s.servers.map((x) => serverGroup(x, s.certs));
  if (s.endpoints.length) every.push(endpointGroup(s));
  const hasContent = (g) => g.sites.length > 0 || g.down;
  const groups = every.filter(hasContent).sort(compareGroups);
  const bare = every.filter((g) => !hasContent(g)).map((g) => g.title);
  if (ui.dashServer !== null && !groups.some((g) => g.title === ui.dashServer)) ui.dashServer = null;

  const all = ui.dashServer === null;
  const shown = groups.filter((g) => all || g.title === ui.dashServer);
  const pick = (test) => shown.flatMap((g) => g.sites.filter((x) => test(x.rank)).map((x) => [g, x]));
  const attention = pick((r) => r <= RANK.warning).sort((a, b) => a[1].rank - b[1].rank || (a[1].cert ? a[1].cert.not_after : 0) - (b[1].cert ? b[1].cert.not_after : 0));
  const healthy = pick((r) => r === RANK.ok);
  const quiet = pick((r) => r >= RANK.other);
  const down = shown.filter((g) => g.down);
  const first = healthy.map(([, x]) => x.cert).filter(Boolean).reduce((a, c) => (!a || c.not_after < a.not_after ? c : a), null);
  const skipped = s.servers
    .filter((x) => bare.includes(x.name) && (!x.enabled || x.status !== "ok"))
    .map((x) => `${x.name} (${x.enabled ? "not scanned yet" : "disabled"})`);

  return [
    head,
    groups.length > 0 && strip(groups),
    runErrors(s),
    attention.length + down.length > 0 && [
      groupHead("Needs attention", attention.length + down.length),
      down.map((g) =>
        alertRow(`down ${g.title}`, "t-warn", `${g.title} is unreachable`, `${g.error}${g.sites.length ? " Showing what the last successful scan found." : ""}`, null, btn("Open Servers", () => go("servers"), { cls: "sm" })),
      ),
      attention.length > MAX_ROWS ? tiles(attention, all) : attention.map(([g, x]) => attentionRow(g, x)),
    ],
    healthy.length > 0 && [groupHead("Healthy", healthy.length, first && `first to expire: ${localTime(first.not_after)} (${days(first.days_left)})`), tiles(healthy, all)],
    quiet.length > 0 && [groupHead("Not monitored", quiet.length), tiles(quiet, all)],
    !groups.length && empty("No HTTPS sites found on your servers yet."),
    all && skipped.length > 0 && h("p", { class: "meta gap-top" }, `Not shown: ${skipped.join(", ")}.`),
  ];
}

function showCertificates(query) {
  ui.certQuery = query;
  ui.certFilter = "all";
  go("certificates");
}

function sitePopView(site) {
  const c = site.cert;
  const entry = (name, value) => value && [h("dt", null, name), h("dd", null, value)];
  return [
    h("h2", { class: "wrap" }, site.name),
    site.note && h("p", { class: `wrap ${RANK_TONE[site.rank]}` }, site.note),
    h(
      "dl",
      null,
      entry("Address", site.addresses.join("\n")),
      c && c.not_after > 0 && entry("Expires", `${localTime(c.not_after)} · ${c.days_left < 0 ? `${days(-c.days_left)} ago` : `${days(c.days_left)} left`}`),
      c && entry("Certificate", certNames(c)),
      c && c.thumbprint && entry("Thumbprint", thumb(c.thumbprint, 40)),
    ),
    c && btn("Show in Certificates", () => showCertificates(site.thumbprint)),
  ];
}

function healthText(c) {
  if (c.unmonitored) return "not monitored";
  if (c.health === "ok") return "healthy";
  return c.health === "expired" && c.subject === "(missing from store)" ? "missing" : c.health;
}

const certFields = (c) => [c.server, c.subject, c.issuer, c.thumbprint, ...c.dns_names, ...c.sites, ...c.bindings];
const certMatches = (c, q) => !q || certFields(c).some((f) => f.toLowerCase().includes(q));

function certRow(c) {
  const left = c.not_after === 0 ? "—" : c.days_left < 0 ? `${days(-c.days_left)} ago` : days(c.days_left);
  const names = certNames(c);
  return {
    key: [c.kind, c.server, c.thumbprint, c.unmonitored].join("|"),
    cells: [
      badge(healthText(c), c.unmonitored ? "disabled" : c.health),
      h("div", null, h("div", null, left), c.not_after > 0 && meta(localTime(c.not_after))),
      h("span", { class: "clamp", title: `${names}\n${c.subject}` }, names),
      c.kind === "endpoint" ? h("div", null, h("div", null, c.server), meta("Endpoint")) : c.server,
      c.sites.length ? h("span", { class: "clamp", title: c.bindings.join("\n") }, c.sites.join(", ")) : "",
      c.issuer ? h("span", { class: "clamp ink2", title: c.issuer }, c.issuer) : "",
      thumb(c.thumbprint, 12),
    ],
  };
}

function pageCertificates(s) {
  const q = ui.certQuery.trim().toLowerCase();
  const keep = { all: () => true, attention: (c) => c.health !== "ok" && !c.unmonitored, healthy: (c) => c.health === "ok" }[ui.certFilter];
  const rows = s.certs.filter((c) => keep(c) && certMatches(c, q));
  return [
    pageHead("Certificates", "Every certificate in use on your servers, plus the TLS endpoints you probe."),
    h(
      "div",
      { class: "inline" },
      input({ type: "search", aria: "Search certificates", cls: "w-l", placeholder: "Search names, servers, sites or thumbprints", value: ui.certQuery, set: (v) => (ui.certQuery = v) }),
      segmented("cert-filter", "Show", ui.certFilter, [["all", "All"], ["attention", "Needs attention"], ["healthy", "Healthy"]], (v) => (ui.certFilter = v)),
      h("span", { class: "vh", role: "status" }, `${rows.length} shown`),
    ),
    h("div", { class: "gap-top" }, rows.length ? h("div", { class: "card tight" }, table("t-certs", "Certificates", ["Status", "Expires", "Names", "Server", "Sites", "Issuer", "Thumbprint"], rows.map(certRow))) : empty("No certificates match.")),
  ];
}

function readBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).replace(/^[^,]*,/, ""));
    r.onerror = () => reject(new Error(`${file.name}: could not be read`));
    r.readAsDataURL(file);
  });
}

async function upload(fileList) {
  const files = [...fileList];
  if (!files.length || !canEdit()) return;
  const big = files.find((f) => f.size > MAX_FILE);
  if (big) return toast(`${big.name} is too large. Files can be up to 10 MB.`, true);
  if (files.reduce((n, f) => n + f.size, 0) > MAX_UPLOAD) return toast("Those files are too large to add together. Add them in smaller groups.", true);
  const password = ui.uploadPw;
  ui.uploadPw = "";
  ui.busy = `Adding ${files.length} file(s)…`;
  if (app.route.page !== "inbox") go("inbox");
  render();
  await attempt(async () => {
    const list = await Promise.all(files.map(async (f) => ({ name: f.name, data: await readBase64(f) })));
    app.inbox = await api("POST", "/api/inbox/upload", { files: list, password });
    toast(`${app.inbox.saved} file(s) added`);
  });
  ui.busy = "";
  render();
}

function filePick(id, text, o) {
  return h(
    "span",
    null,
    h("input", {
      id,
      type: "file",
      class: "vh",
      tabindex: "-1",
      "aria-hidden": "true",
      multiple: !!o.multiple,
      accept: o.accept,
      onchange: (e) => {
        const files = [...e.target.files];
        e.target.value = "";
        o.pick(files);
      },
    }),
    btn(text, () => document.getElementById(id).click(), { icon: o.icon }),
  );
}

const KEY_TYPES = [["rsa2048", "RSA2048"], ["rsa3072", "RSA3072"], ["rsa4096", "RSA4096"], ["ecdsa-p256", "ECDSA P256"], ["ecdsa-p384", "ECDSA P384"]];

async function createCsr(e) {
  e.preventDefault();
  ui.busy = "Generating key and CSR…";
  render();
  await attempt(async () => {
    const f = ui.csr;
    const made = await api("POST", "/api/requests", { ...f, sans: splitList(f.sans) });
    ui.csr = { ...freshUi().csr, key_type: f.key_type };
    openDialog({ kind: "csr", request: made });
    loadInbox();
  });
  ui.busy = "";
  render();
}

function csrForm() {
  const f = ui.csr;
  const text = (key, name, placeholder, maxlength) => field(`csr-${key}`, name, input({ id: `csr-${key}`, value: f[key], placeholder, maxlength, set: (v) => (f[key] = v) }));
  return h(
    "form",
    { class: "card", onsubmit: createCsr, novalidate: true },
    h("h2", null, "Create a CSR"),
    hint("Optional, for teams that order certificates themselves."),
    h(
      "div",
      { class: "form2 gap-top" },
      text("common_name", "Common name", "e.g. shop.example.com"),
      field("csr-key", "Key", select({ id: "csr-key", cls: "", value: f.key_type, options: KEY_TYPES, set: (v) => (f.key_type = v) })),
      text("organization", "Organization"),
      text("org_unit", "Department"),
      text("locality", "City"),
      text("state", "State"),
      text("country", "Country code", "e.g. OM", "2"),
    ),
    field(
      "csr-sans",
      "Additional names, one per line",
      h("textarea", {
        id: "csr-sans",
        class: "input",
        rows: "2",
        spellcheck: "false",
        placeholder: "e.g. www.shop.example.com",
        value: f.sans,
        oninput: (e) => {
          f.sans = e.target.value;
          render();
        },
      }),
    ),
    btn("Generate CSR", null, { type: "submit", disabled: !!ui.busy }),
  );
}

const uploaded = (file) => /^inbox[\\/]/.test(file);

function inboxRow(i) {
  return {
    key: i.file,
    cells: [
      badge(i.status.replace(/-/g, " "), i.status),
      h("span", { class: "mono" }, i.file),
      i.names.join(", "),
      i.not_after > 0 ? localTime(i.not_after) : "",
      i.message || i.thumbprint ? h("div", { class: "stack-s" }, i.message && meta(sentence(i.message)), i.thumbprint && h("div", null, thumb(i.thumbprint, 12))) : "",
      canEdit() &&
        uploaded(i.file) &&
        h("div", { class: "actions" }, btn("Remove", () => confirmThen("Remove file", `Remove ${i.file} from the inbox?`, "Remove", () => post("/api/inbox/delete", { file: i.file }, "File removed").then(loadInbox)), { cls: "sm", aria: `Remove ${i.file}` })),
    ],
  };
}

function requestRow(r) {
  const remove = () =>
    confirmThen("Delete request", "Delete this CSR and its private key? A certificate issued for it could then no longer be installed.", "Delete", () => post("/api/requests/delete", { id: r.id }, "Request deleted").then(loadInbox));
  return {
    key: r.id,
    cells: [
      localTime(r.created, true),
      r.sans.join(", "),
      r.key_type,
      r.thumbprint ? badge("certificate received", "ready") : badge("waiting for certificate", "pending"),
      h("div", { class: "actions" }, btn("View CSR", () => openDialog({ kind: "csr", request: r }), { cls: "sm" }), canEdit() && btn("Delete", remove, { cls: "danger" })),
    ],
  };
}

function pageInbox() {
  const d = app.inbox;
  const needs = d ? d.items.filter((i) => i.status === "needs-key" || i.status === "error").length : 0;
  return [
    pageHead("Inbox", "Add the files you received (.pfx, .crt/.cer with a .key, .p7b or the CA's .zip). Each certificate is paired with its key and deployed on the next sync."),
    canEdit() &&
      h(
        "div",
        { class: "cols2" },
        h(
          "div",
          { class: "card" },
          h("h2", null, "Add certificates"),
          h("div", { class: "gap-top" }, field("upload-pw", "Password, if the files have one", secretInput({ id: "upload-pw", cls: "w-m", value: ui.uploadPw, set: (v) => (ui.uploadPw = v) }))),
          filePick("upload-files", "Choose files…", { icon: "upload", multiple: true, accept: ".pfx,.p12,.crt,.cer,.pem,.der,.key,.p7b,.p7c,.zip,.txt", pick: upload }),
          h("p", { class: "meta gap-top" }, "You can also drag files onto this page."),
          d && h("p", { class: "meta wrap" }, `Reading ${d.dirs.join(", ")}`),
          d && d.source_kind === "none" && h("p", { class: "small t-warn" }, "The certificate source is \"None (monitor only)\", so nothing is deployed. Choose \"Certificate folder\" in Settings."),
        ),
        csrForm(),
      ),
    h(
      "div",
      { class: "section inline" },
      h("h2", null, "Files found"),
      d && h("span", { class: "meta" }, `${d.ready} ready to deploy${needs ? `, ${needs} need${needs === 1 ? "s" : ""} attention` : ""}`),
      h("span", { class: "right" }, btn("Refresh", loadInbox, { icon: "refresh" })),
    ),
    !d ? spinner("Loading…") : d.items.length ? h("div", { class: "card tight" }, table("t-inbox", "Files found", ["Status", "File", "Names", "Expires", "Details", ""], d.items.map(inboxRow))) : empty("Nothing here yet. Add the files you received."),
    section("Certificate requests"),
    app.requests && app.requests.length
      ? h("div", { class: "card tight" }, table("t-reqs", "Certificate requests", ["Created", "Names", "Key", "Status", ""], app.requests.map(requestRow)))
      : empty("No CSRs created in CertSync. This is optional; certificates you receive as files work without it."),
  ];
}

const NOUNS = { iis: ["site", "sites"], npm: ["host", "hosts"], ssh: ["location", "locations"] };
const kindOf = (kind) => (Object.hasOwn(NOUNS, kind) ? kind : "iis");

function syncCell(server, b) {
  if (b.managed_by) return h("span", { class: "t-muted", title: `${sentence(b.managed_by)}; CertSync leaves it alone` }, "No");
  if (server.sync_all_sites || listed(server.sync_sites, b.site)) return h("span", { class: "t-ok" }, "Yes");
  return h("span", { class: "t-muted", title: "Not selected for sync on this server" }, "No");
}

function bindingTable(server, kind) {
  const heads = {
    iis: ["Site", "Binding", "SNI", "Sync", "Certificate"],
    npm: ["Host", "Names", "Renewed by", "Sync", "Certificate"],
    ssh: ["Location", "File", "Sync", "Certificate"],
  }[kind];
  const rows = server.bindings.map((b, i) => {
    const site = listed(server.unmonitored_sites, b.site)
      ? h("div", null, h("div", null, b.site), h("span", { class: "meta", title: "No expiry or missing-certificate alerts for this one" }, "Not monitored"))
      : b.site;
    const middle = {
      iis: () => [h("span", { class: "mono" }, b.binding), b.ccs ? "CCS" : b.sni ? "Yes" : "No"],
      npm: () => [h("span", { title: b.binding }, b.names && b.names.length ? b.names.join(", ") : b.host), b.managed_by ? h("span", { class: "ink2" }, b.managed_by) : "CertSync"],
      ssh: () => [h("span", { class: "mono" }, b.binding)],
    }[kind]();
    return { key: `${i}|${b.site}|${b.binding}`, cells: [site, ...middle, syncCell(server, b), thumb(b.thumbprint, 40)] };
  });
  return table(`t-${kind}`, `${sentence(NOUNS[kind][1])} on ${server.name}`, heads, rows);
}

function configServer(name) {
  return app.cfg && app.cfg.servers.find((x) => label(x) === name);
}

function editServer(server) {
  const saved = configServer(server.name);
  if (!saved) return toast("The server's settings haven't loaded yet. Try again in a moment.", true);
  const known = [];
  for (const site of [...server.bindings.map((b) => b.site), ...saved.sync_sites, ...saved.unmonitored_sites]) if (!listed(known, site)) known.push(site);
  openServerDialog(saved, known.sort(byName));
}

function removeServer(name) {
  confirmThen("Remove server", `Remove ${name} from CertSync? Nothing is changed on the server itself.`, "Remove", () =>
    attempt(() =>
      changeConfig((cfg) => {
        const rest = cfg.servers.filter((x) => label(x) !== name);
        if (rest.length === cfg.servers.length) throw new Error(`${name} is no longer in the list.`);
        cfg.servers = rest;
      }, "Server removed"),
    ),
  );
}

function serverCard(server, s) {
  const kind = kindOf(server.kind);
  const open = !!ui.openServers[server.name];
  const status = { ok: "reachable", error: "unreachable" }[server.status] || "not checked";
  const helper = server.helper || (configServer(server.name) || {}).helper;
  const mode = { iis: helper ? `through ${helper}` : server.local ? "this machine" : "remote (WinRM)", npm: "Nginx Proxy Manager", ssh: "SSH" }[kind];
  const count = { iis: "HTTPS binding(s)", npm: "proxy host(s)", ssh: "certificate location(s)" }[kind];
  const noIis = kind === "iis" && server.status === "ok" && !server.iis ? " · IIS not installed" : "";
  const [show, hide] = { iis: ["Bindings", "Hide bindings"], npm: ["Hosts", "Hide hosts"], ssh: ["Locations", "Hide locations"] }[kind];
  const none = { iis: "No HTTPS bindings.", npm: "No hosts with a certificate.", ssh: "No certificate locations." }[kind];
  const toggle = () => {
    ui.openServers = { ...ui.openServers, [server.name]: !open };
    render();
  };
  return h(
    "div",
    { key: server.name, class: "card" },
    h(
      "div",
      { class: "server-row" },
      h(
        "div",
        { class: "stack-s grow wrap" },
        h("div", { class: "inline" }, h("h2", null, server.name), badge(status, server.status), !server.enabled && badge("disabled", "disabled")),
        meta(`${server.host} · ${mode} · ${server.bindings.length} ${count} · checked ${relative(server.checked, s.now)}${noIis}`),
        h("span", { class: "small ink2" }, server.sync_all_sites ? `Sync updates all ${NOUNS[kind][1]}` : `Sync updates only ${server.sync_sites.join(", ")}`),
        server.error && h("span", { class: "small t-crit" }, server.error),
      ),
      h(
        "div",
        { class: "actions" },
        btn(open ? hide : show, toggle, { cls: "sm", expanded: String(open) }),
        canEdit() && [btn("Edit", () => editServer(server), { cls: "sm", aria: `Edit ${server.name}` }), btn("Remove", () => removeServer(server.name), { cls: "danger", aria: `Remove ${server.name}` })],
      ),
    ),
    open && h("div", { class: "gap-top" }, server.bindings.length ? bindingTable(server, kind) : hint(none)),
  );
}

async function addEndpoint(e) {
  e.preventDefault();
  const added = { host: ui.endpoint.host.trim(), port: ui.endpoint.port || 443, sni: ui.endpoint.sni.trim() };
  if (!added.host) {
    focusNext = "#ep-host";
    return render();
  }
  await attempt(async () => {
    await changeConfig((cfg) => {
      if (cfg.endpoints.some((x) => ci(x.host, added.host) && x.port === added.port && ci(x.sni, added.sni))) throw new Error(`${added.host}:${added.port} is already in the list.`);
      cfg.endpoints.push(added);
    }, "Endpoint added");
    ui.endpoint = freshUi().endpoint;
    render();
  });
}

function endpointRow(e, s) {
  const st = s.endpoints.find((x) => x.host === e.host && x.port === e.port);
  const address = `${e.host}:${e.port}`;
  const remove = () =>
    confirmThen("Remove endpoint", `Stop checking ${address}?`, "Remove", () =>
      attempt(() =>
        changeConfig((cfg) => {
          cfg.endpoints = cfg.endpoints.filter((x) => !(x.host === e.host && x.port === e.port && x.sni === e.sni));
        }, "Endpoint removed"),
      ),
    );
  return h(
    "div",
    { key: `${address}|${e.sni}`, class: "ep" },
    h("span", { class: "mono wrap" }, address),
    e.sni && meta(`SNI ${e.sni}`),
    st ? badge(st.ok ? "ok" : "error", st.ok ? "ok" : "error") : badge("pending", "pending"),
    st && st.ok && st.cert && meta(`expires ${localTime(st.cert.not_after)}`),
    canEdit() && h("span", { class: "right" }, btn("Remove", remove, { cls: "danger", aria: `Remove ${address}` })),
    st && !st.ok && st.error && h("span", { class: "err small t-crit wrap" }, st.error),
  );
}

function pageServers(s) {
  const ep = ui.endpoint;
  const endpoints = app.cfg ? app.cfg.endpoints : s.endpoints;
  return [
    pageHead(
      "Servers",
      isLinux()
        ? "Servers CertSync reads and updates: Nginx Proxy Manager, Linux or Docker hosts over SSH, and IIS through a Windows helper."
        : "Servers CertSync reads and updates: IIS on this machine (\"localhost\") or over WinRM, Nginx Proxy Manager, and Linux or Docker hosts over SSH.",
      canEdit() && btn("Add server", () => openServerDialog(null, []), { icon: "add", disabled: !app.cfg }),
    ),
    s.servers.length ? s.servers.map((x) => serverCard(x, s)) : empty(canEdit() ? "No servers yet. Add one to get started." : "No servers yet."),
    section("TLS endpoints", "Extra hosts to probe over the network (load balancers, external sites). Their certificates are checked for expiry but never changed."),
    h(
      "div",
      { class: "card" },
      endpoints.map((e) => endpointRow(e, s)),
      !endpoints.length && !canEdit() && hint("None yet."),
      canEdit() &&
        h(
          "form",
          { class: "ep-add", onsubmit: addEndpoint, novalidate: true },
          field("ep-host", "Host", input({ id: "ep-host", value: ep.host, placeholder: "e.g. www.example.com", set: (v) => (ep.host = v) })),
          field("ep-port", "Port", numInput({ id: "ep-port", value: ep.port, min: 1, max: 65535, set: (v) => (ep.port = v) })),
          field("ep-sni", "SNI name", input({ id: "ep-sni", value: ep.sni, placeholder: "optional", set: (v) => (ep.sni = v) })),
          btn("Add endpoint", null, { type: "submit", disabled: !ep.host.trim() }),
        ),
    ),
  ];
}

function parseIso(text) {
  const m = /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)/.exec(text);
  return m && Math.floor(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000);
}

function alertParts(message) {
  const dash = message.indexOf(" — ");
  const head = dash < 0 ? message : message.slice(0, dash);
  const m = /^(.*?) \[(.*?)\] expires (.*)$/.exec(head);
  const ts = m && parseIso(m[3].trim());
  if (!ts) return null;
  const sites = dash < 0 ? "" : message.slice(dash + 3);
  return { names: m[1], thumbprint: m[2], ts, sites: sites ? sites.split("), ").map((x) => (x.endsWith(")") ? x : `${x})`)) : [] };
}

function alertCard(a, s) {
  const parts = alertParts(a.message);
  const state = a.resolved ? badge("resolved", "ok") : a.acknowledged ? badge("acknowledged", "acknowledged") : canEdit() && btn("Acknowledge", () => post("/api/alerts/ack", { ids: [a.id] }, "Acknowledged"), { aria: `Acknowledge: ${a.title}` });
  return h(
    "div",
    { key: a.id, class: `card ${a.resolved || a.acknowledged ? "quiet" : ""}` },
    h(
      "div",
      { class: "server-row" },
      h(
        "div",
        { class: "stack-s grow wrap" },
        h("div", { class: "inline" }, badge(a.level, a.level), a.server && meta(a.server)),
        h("h2", null, a.title),
        h("span", { class: "small ink2" }, parts ? `${parts.names}, expires ${localTime(parts.ts, true)}` : a.message),
        parts && h("div", { class: "inline" }, meta("Thumbprint"), thumb(parts.thumbprint, 16)),
        parts &&
          parts.sites.length > 0 &&
          h("details", null, h("summary", null, `Used by ${parts.sites.length} binding${parts.sites.length === 1 ? "" : "s"}`), h("ul", { class: "small ink2" }, parts.sites.map((x) => h("li", null, x)))),
        meta(`First seen ${localTime(a.first_ts, true)} · last ${relative(a.last_ts, s.now)}${a.count > 1 ? ` · seen ${a.count}×` : ""} · ${a.category}`),
      ),
      h("div", { class: "actions" }, state),
    ),
  );
}

async function testAlert() {
  closePop(true);
  await attempt(async () => {
    const r = await api("POST", "/api/alerts/test", {});
    if (r.ok) toast("Test alert sent to all enabled channels");
    else toast(`Some channels failed: ${(r.errors || []).join("; ")}`, true);
    poll();
  });
}

function pageAlerts(s) {
  const keep = { open: (a) => !a.resolved && !a.acknowledged, all: () => true }[ui.alertFilter] || ((a) => a.level === ui.alertFilter);
  const list = s.alerts.filter(keep);
  return [
    pageHead("Alerts", "Expiry warnings, failed syncs and everything else that needs a look."),
    h(
      "div",
      { class: "inline" },
      segmented("alert-filter", "Show", ui.alertFilter, [["open", "Open"], ["all", "All"], ["critical", "Critical"], ["warning", "Warning"], ["info", "Info"]], (v) => (ui.alertFilter = v)),
      canEdit() &&
        h(
          "span",
          { class: "right inline" },
          btn("Acknowledge all", () => post("/api/alerts/ack", { ids: [] }, "All alerts acknowledged"), { disabled: !s.open_alerts }),
          btn("More", (e) => togglePop(e, { key: "alerts-more", kind: "alerts" }), { after: "down", expanded: String(!!ui.pop && ui.pop.key === "alerts-more") }),
        ),
    ),
    h("div", { class: "gap-top" }, list.length ? list.map((a) => alertCard(a, s)) : empty(ui.alertFilter === "open" ? "No open alerts. All good." : "No alerts.")),
  ];
}

const canRollBack = (c) => ["verified", "applied"].includes(c.status) && c.bindings.some((b) => b.old_thumbprint);

function rollBack(id) {
  confirmThen("Roll back change", `Roll back change #${id}? The bindings go back to their previous certificate and the new one is held back from future syncs.`, "Roll back", async () => {
    ui.busy = `Rolling back change #${id}…`;
    render();
    await post("/api/history/rollback", { id }, `Change #${id} rolled back`);
    ui.busy = "";
    render();
  });
}

function historyRow(c) {
  return {
    key: c.id,
    cells: [
      c.id,
      localTime(c.ts, true),
      c.server,
      h("div", { class: "stack-s" }, c.bindings.map((b) => h("span", { title: `Was ${b.old_thumbprint || "none"}` }, `${b.site} ${b.binding}`))),
      h("div", { class: "stack-s" }, h("span", { class: "clamp", title: c.names.join(", ") }, c.names.join(", ")), h("div", { class: "inline" }, thumb(c.new_thumbprint, 12), meta(`expires ${localTime(c.new_not_after)}`))),
      h("div", { class: "stack-s" }, h("div", { class: "inline" }, badge(c.status.replace(/-/g, " "), c.status), c.hold && badge("held", "held")), c.detail && h("span", { class: "meta clamp", title: c.detail }, sentence(c.detail))),
      canEdit() &&
        (canRollBack(c) || c.hold) &&
        h(
          "div",
          { class: "actions" },
          canRollBack(c) && btn("Roll back", () => rollBack(c.id), { cls: "danger", aria: `Roll back change ${c.id}`, disabled: !!ui.busy }),
          c.hold && btn("Release", () => post("/api/history/release", { id: c.id }, "Released; the next sync may deploy it again"), { cls: "sm", aria: `Release change ${c.id}` }),
        ),
    ],
  };
}

function lastSyncRow(c, i) {
  return {
    key: `${i}|${c.server}|${c.site}|${c.binding}`,
    cells: [
      badge(c.status.replace(/-/g, " "), c.status),
      c.server,
      `${c.site} ${c.binding}`,
      h("span", null, thumb(c.old_thumbprint, 8), meta(" → "), thumb(c.new_thumbprint, 8)),
      c.detail ? h("span", { class: "meta", title: c.origin }, sentence(c.detail)) : "",
    ],
  };
}

function auditView() {
  if (app.auditError) return h("p", { class: "empty t-crit" }, app.auditError);
  if (!app.audit) return spinner("Loading…");
  if (!app.audit.length) return empty("Nothing recorded yet.");
  return h(
    "div",
    { class: "card tight" },
    table("t-audit", "Who did what", ["When", "User", "Action", "Address"], app.audit.map((a, i) => ({ key: `${app.audit.length - i}`, cells: [localTime(a.ts, true), a.user, a.action, a.ip ? h("span", { class: "mono" }, a.ip) : ""] }))),
  );
}

function pageActivity(s) {
  const who = app.route.sub === "who";
  const tabs = h(
    "div",
    { class: "inline" },
    segmented("activity-tab", "Activity", who ? "who" : "changes", [["changes", "Changes and log"], ["who", "Who did what"]], (v) => go("activity", v === "who" ? "who" : "")),
    who && h("span", { class: "right" }, btn("Refresh", loadAudit, { icon: "refresh" })),
  );
  if (who) return [pageHead("Activity", "Who signed in to CertSync and what they changed, newest first."), tabs, h("div", { class: "gap-top" }, auditView())];
  const last = s.last_sync;
  const logTone = { warn: "t-warn", error: "t-crit" };
  return [
    pageHead("Activity", "What CertSync changed, what the last sync did, and the engine log."),
    tabs,
    section("Change history", "Every binding change CertSync made. Roll back puts the previous certificate back and holds the new one so the next sync does not redeploy it; Release allows it again."),
    s.history.length ? h("div", { class: "card tight" }, table("t-hist", "Change history", ["#", "When", "Server", "Bindings", "Certificate", "Result", ""], s.history.map(historyRow))) : empty("No changes made yet."),
    section("Last sync"),
    last && last.changes.length ? h("div", { class: "card tight" }, table("t-last", "Last sync", ["Result", "Server", "Site / binding", "Old → new", "Details"], last.changes.map(lastSyncRow))) : empty(last ? last.message : "No sync has run yet."),
    section("Log"),
    h(
      "div",
      { class: "card" },
      h("ul", { class: "log", tabindex: "0", "aria-label": "Engine log" }, s.log.map((l, i) => h("li", { key: s.log.length - i }, h("span", { class: "t-muted" }, localTime(l.ts, true)), h("span", { class: `wrap ${logTone[l.level] || "ink2"}` }, l.msg)))),
      !s.log.length && hint("Nothing logged yet."),
    ),
  ];
}

const newServer = () => ({
  kind: "iis", name: "", host: "", helper: "", enabled: true, username: "", password: "", use_ssl: false, port: 0,
  sync_all_sites: true, sync_sites: [], unmonitored_sites: [], private_key: "", sudo: false, deployments: [],
});
const newDeployment = () => ({ name: "", cert_path: "", key_path: "", chain_path: "", reload: "", check: "" });

function openServerDialog(saved, known, preset, scanAfter) {
  const s = saved ? { ...newServer(), ...clone(saved) } : { ...newServer(), ...preset };
  if (isLinux() && s.kind === "iis" && !s.helper) {
    if (!saved && !preset && !helpers().length) s.kind = "npm";
    else if (!saved && helpers().length) s.helper = helpers()[0].name;
  }
  openDialog({ kind: "server", saved: saved ? clone(saved) : null, before: clone(s), s, known, newSite: "", testing: false, testNo: 0, test: null, asked: false, keyFile: "", keyError: "", lastNames: s.deployments.map((x) => x.name), scanAfter, saving: false, error: "" });
}

function setKind(d, kind) {
  const s = d.s;
  Object.assign(d, { known: [], newSite: "", test: null, testing: false, asked: false, keyError: "", error: "" });
  d.testNo++;
  Object.assign(s, { kind, port: 0, sync_sites: [], unmonitored_sites: [] });
  if (s.password === MASK) s.password = "";
  if (s.private_key === MASK) s.private_key = "";
  if (kind === "ssh" && !s.deployments.length) {
    s.deployments.push(newDeployment());
    d.lastNames.push("");
  }
}

function testSummary(kind, r, sites) {
  if (kind === "npm") return `Connected to Nginx Proxy Manager: ${r.bindings} proxy host(s), ${r.certs} certificate(s).`;
  if (kind === "ssh") return `Connected to ${r.computer || "?"}: ${r.bindings} certificate location(s) read.`;
  return `Connected to ${r.computer || "?"}: ${r.iis ? `${sites.length} HTTPS site(s), ${r.bindings} HTTPS binding(s)` : "IIS not installed"}, ${r.certs} certificate(s) in store.`;
}

async function testServer(d) {
  const no = ++d.testNo;
  const kind = d.s.kind;
  Object.assign(d, { testing: true, asked: true, test: null });
  render();
  let test;
  try {
    const body = d.saved ? { ...d.s, name: label(d.saved) } : d.s;
    const r = await api("POST", "/api/servers/test", body);
    const sites = r.sites || [];
    if (r.ok && d.testNo === no) {
      for (const site of sites) if (!listed(d.known, site)) d.known.push(site);
      d.known.sort(byName);
    }
    test = r.ok ? { ok: true, text: testSummary(kind, r, sites) } : { ok: false, text: readable(r.error || "failed") };
  } catch (e) {
    test = { ok: false, text: e.message };
  }
  if (d.testNo !== no) return;
  Object.assign(d, { testing: false, test });
  render();
}

const canLoadSites = (s) => !!s.host.trim() && (s.kind !== "npm" || (!!s.username.trim() && !!s.password)) && !(s.kind === "iis" && isLinux() && !s.helper);

function autoLoadSites(d) {
  if (d.s.kind !== "ssh" && !d.s.sync_all_sites && !d.known.length && !d.asked && !d.testing && canLoadSites(d.s)) testServer(d);
}

function readKey(name, text) {
  if (text.includes("\ufffd") || text.includes("\0")) throw new Error("That file isn't a private key in text form (OpenSSH or PEM).");
  if (text.includes("PuTTY-User-Key-File")) throw new Error("That's a PuTTY key. Export it with PuTTYgen (Conversions > Export OpenSSH key) and choose that file.");
  if (!text.includes("PRIVATE KEY")) throw new Error("That file isn't a private key. Choose the private key (e.g. id_ed25519), not the .pub file.");
  if (text.includes("ENCRYPTED")) throw new Error("That key has a passphrase. CertSync needs a key without one.");
  const key = text.replace(/^\ufeff/, "").replace(/\r\n/g, "\n");
  return key.endsWith("\n") ? key : `${key}\n`;
}

async function pickKey(d, file) {
  if (!file) return;
  try {
    if (file.size > 64 * 1024) throw new Error("That file is too large to be a private key.");
    d.s.private_key = readKey(file.name, await file.text());
    d.keyFile = file.name;
    d.keyError = "";
  } catch (e) {
    d.keyError = e.message;
  }
  render();
}

function renameLocation(d, i, name) {
  const s = d.s;
  const last = d.lastNames[i];
  s.deployments[i].name = name;
  if (!name.trim()) return;
  if (last && last.trim() && !s.deployments.some((x) => ci(x.name.trim(), last.trim()))) {
    const swap = (list) => list.map((x) => (ci(x.trim(), last.trim()) ? name.trim() : x));
    s.sync_sites = swap(s.sync_sites);
    s.unmonitored_sites = swap(s.unmonitored_sites);
  }
  d.lastNames[i] = name;
}

const badPath = (p) => !!p.trim() && !p.trim().startsWith("/");

function locationCard(d, x, i) {
  const key = d.locKeys.get(x);
  const text = (name, prop, placeholder) =>
    field(`loc-${key}-${prop}`, name, input({ id: `loc-${key}-${prop}`, value: x[prop], placeholder, set: (v) => (prop === "name" ? renameLocation(d, i, v) : (x[prop] = v)) }));
  const title = x.name.trim() || `Location ${i + 1}`;
  const remove = () => {
    d.s.deployments.splice(i, 1);
    d.lastNames.splice(i, 1);
    render();
  };
  return h(
    "div",
    { key, class: "box", role: "group", "aria-label": title },
    h("div", { class: "inline" }, h("span", { class: "strong wrap grow" }, title), btn("Remove", remove, { cls: "danger", aria: `Remove ${title}` })),
    h(
      "div",
      { class: "form2 gap-top" },
      text("Name", "name", "e.g. shop"),
      text("Reload command", "reload", "e.g. docker restart web"),
      text("Certificate file", "cert_path", "e.g. /etc/nginx/ssl/shop.crt"),
      text("Key file", "key_path", "blank = in the certificate file"),
      text("Chain file", "chain_path", "blank = full chain in the certificate file"),
      text("Check address", "check", "optional, e.g. app.example.com:443"),
    ),
    [x.cert_path, x.key_path, x.chain_path].some(badPath) && h("p", { class: "small t-warn" }, "Paths are on the Linux host and start with /"),
  );
}

function reachedThrough(s) {
  const list = helpers();
  if (isLinux() && !list.length) {
    const open = () => {
      ui.dialogs = [];
      go("settings", "helpers");
    };
    return row(
      null,
      "Reached through",
      h("p", { class: "small t-warn" }, "CertSync can't manage IIS from Linux by itself. It works through CertSync Manager on a Windows machine. ", h("button", { type: "button", class: "link", onclick: open }, "Add a Windows helper in Settings")),
    );
  }
  if (!list.length && !s.helper) return null;
  const options = list.map((x) => [x.name, x.name]);
  if (s.helper && !list.some((x) => x.name === s.helper)) options.push([s.helper, `${s.helper} (removed)`]);
  if (!isLinux()) options.unshift(["", "Directly"]);
  else if (!s.helper) options.unshift(["", "Choose a helper…"]);
  return [row("srv-helper", "Reached through", select({ id: "srv-helper", value: s.helper, options, set: (v) => (s.helper = v) })), s.helper && row(null, "", hint(`"localhost" as the host means ${s.helper} itself.`))];
}

function serverFields(d) {
  const s = d.s;
  const load = () => autoLoadSites(d);
  const text = (prop, name, placeholder) => row(`srv-${prop}`, name, input({ id: `srv-${prop}`, cls: "w-m", value: s[prop], placeholder, onchange: load, set: (v) => (s[prop] = v) }));
  const secret = (name) => row("srv-password", name, secretInput({ id: "srv-password", cls: "w-m", value: s.password, onchange: load, set: (v) => (s.password = v) }));
  const port = (name, placeholder) => row("srv-port", name, numInput({ id: "srv-port", value: s.port, min: 0, max: 65535, blank: 0, placeholder, set: (v) => (s.port = v) }));
  const enabled = check("Enabled", s.enabled, (v) => (s.enabled = v));
  const name = row("srv-name", "Display name", input({ id: "srv-name", cls: "w-m", value: s.name, focus: true, placeholder: { iis: "e.g. WEB01", npm: "e.g. Proxy", ssh: "e.g. DOCKER01" }[s.kind], set: (v) => (s.name = v) }));
  if (s.kind === "iis") {
    return [
      name,
      reachedThrough(s),
      text("host", "Host", isLinux() ? "e.g. web01.corp.local" : "e.g. web01.corp.local or localhost"),
      text("username", "WinRM user", s.helper ? "Blank = the account the helper runs as" : "Blank = the account CertSync runs as"),
      secret("WinRM password"),
      port("WinRM port", "default"),
      row(null, "", check("WinRM over HTTPS", s.use_ssl, (v) => (s.use_ssl = v)), enabled),
    ];
  }
  if (s.kind === "npm") {
    const url = s.host.trim().toLowerCase();
    return [
      name,
      text("host", "Admin URL", "http://10.0.0.5:81"),
      url && !/^https?:\/\//.test(url) && row(null, "", h("span", { class: "small t-warn" }, "Start with http:// or https://")),
      text("username", "Login email", "e.g. admin@example.com"),
      secret("Password"),
      row(null, "", enabled),
    ];
  }
  const keyState = !s.private_key ? "No key yet" : s.private_key === MASK ? "Saved key (unchanged)" : d.keyFile ? `Key loaded from ${d.keyFile}` : "Key loaded";
  for (const x of s.deployments) if (!d.locKeys.has(x)) d.locKeys.set(x, nextId++);
  const add = () => {
    const x = newDeployment();
    s.deployments.push(x);
    d.lastNames.push("");
    d.locKeys.set(x, nextId);
    focusNext = `#loc-${nextId++}-name`;
    render();
  };
  return [
    name,
    text("host", "Host", "e.g. docker01.example.com"),
    port("Port", "22"),
    text("username", "User", "e.g. deploy"),
    row(null, "Private key", filePick("srv-key", "Choose key file…", { pick: (files) => pickKey(d, files[0]) }), h("span", { class: "meta wrap" }, keyState)),
    d.keyError && row(null, "", h("span", { class: "small t-crit", role: "alert" }, d.keyError)),
    row(null, "", h("div", null, check("Run commands with sudo (needs passwordless sudo)", s.sudo, (v) => (s.sudo = v)), h("div", null, enabled))),
    h("h3", { class: "sub" }, "Certificate locations"),
    hint("Each file set on the host that holds a certificate, and the command that makes the app load a new one."),
    s.deployments.map((x, i) => locationCard(d, x, i)),
    h("div", { class: "gap-top" }, btn("Add location", add, { icon: "add" })),
  ];
}

function siteChecks(names, on, set) {
  return h("div", { class: "checks" }, names.map((name) => check(name, on(name), (v) => set(name, v), { key: name })));
}

function chooseSites(d, one, many) {
  const s = d.s;
  const hasHost = !!s.host.trim();
  const add = () => {
    const name = d.newSite.trim();
    if (!name) return;
    if (!listed(d.known, name)) d.known.push(name);
    if (!listed(s.sync_sites, name)) s.sync_sites.push(name);
    d.newSite = "";
    render();
  };
  let info = null;
  if (d.testing) info = spinner(`Loading ${many} from ${s.host.trim()}…`);
  else if (!hasHost) info = hint(`Enter the ${s.kind === "npm" ? "admin URL" : "host"} above to load its ${many}.`);
  else if (!d.known.length && d.test) {
    if (!d.test.ok) info = hint(`Couldn't load the ${one} list. Check the connection settings above, then try again, or type a ${one} name below.`);
    else info = hint(s.kind === "npm" ? "No proxy hosts with a certificate in Nginx Proxy Manager. Type a host name below." : "No sites with an HTTPS binding on this server. Type a site name below.");
  }
  const tip = s.kind === "npm" ? "Sign in to Nginx Proxy Manager and list its hosts that have a certificate" : "Connect to the server and list its sites that have HTTPS bindings";
  return [
    h("div", { class: "inline" }, info, !d.testing && btn(d.known.length ? "Refresh list" : `Load ${many}`, () => testServer(d), { disabled: !hasHost, title: tip })),
    siteChecks(d.known, (n) => listed(s.sync_sites, n), (n, v) => (s.sync_sites = setListed(s.sync_sites, n, v))),
    h(
      "div",
      { class: "inline" },
      input({
        aria: `Add a ${one} by name`,
        cls: "w-s",
        value: d.newSite,
        placeholder: s.kind === "npm" ? "e.g. app.example.com" : "e.g. Default Web Site",
        set: (v) => (d.newSite = v),
        onkeydown: (e) => {
          if (e.key !== "Enter") return;
          e.preventDefault();
          add();
        },
      }),
      btn(`Add ${one}`, add, { disabled: !d.newSite.trim() }),
    ),
    !s.sync_sites.length && h("p", { class: "small t-warn" }, `Select at least one ${one}.`),
  ];
}

function chooseLocations(s, names) {
  if (!names.length) return hint("Name the locations above to choose from them.");
  return [
    siteChecks(names, (n) => listed(s.sync_sites, n), (n, v) => (s.sync_sites = setListed(s.sync_sites, n, v))),
    !s.sync_sites.some((x) => listed(names, x)) && h("p", { class: "small t-warn" }, "Select at least one location."),
  ];
}

function monitorSites(d, names, one, many) {
  const s = d.s;
  if (names.length) return siteChecks(names, (n) => !listed(s.unmonitored_sites, n), (n, v) => (s.unmonitored_sites = setListed(s.unmonitored_sites, n, !v)));
  if (s.kind === "ssh" || !s.sync_all_sites) return hint(`Every ${one} is monitored. They're listed here once known.`);
  return d.testing ? null : btn(`Load ${many}`, () => testServer(d), { disabled: !canLoadSites(s) });
}

async function saveServer(d) {
  const s = clone(d.s);
  s.host = s.host.trim();
  s.name = s.name.trim();
  d.error = "";
  if (!s.host) d.error = s.kind === "npm" ? "Admin URL is required" : "Host is required";
  else if (s.kind === "iis" && isLinux() && !s.helper) d.error = "Choose the Windows helper this server is reached through.";
  if (d.error) return render();
  if (s.kind !== "iis") s.helper = "";
  if (s.kind === "ssh") {
    for (const x of s.deployments) for (const prop of Object.keys(newDeployment())) x[prop] = x[prop].trim();
    const names = s.deployments.map((x) => x.name);
    s.sync_sites = s.sync_sites.filter((x) => listed(names, x.trim()));
    s.unmonitored_sites = s.unmonitored_sites.filter((x) => listed(names, x.trim()));
  }
  d.saving = true;
  render();
  try {
    await changeConfig((cfg) => {
      if (!d.saved) {
        cfg.servers.push(s);
        return;
      }
      const at = cfg.servers.findIndex((x) => label(x) === label(d.saved));
      if (at < 0) throw new Error(`${label(d.saved)} was removed or renamed by someone else. Close this and check the Servers page.`);
      const changed = Object.keys(s).filter((k) => !same(s[k], d.before[k]));
      for (const k of changed) cfg.servers[at][k] = s[k];
    }, "Server saved");
    closeDialog(d);
    if (d.scanAfter) finderScan();
  } catch (e) {
    d.error = e.message;
  }
  d.saving = false;
  render();
}

function serverDialog(d) {
  const s = d.s;
  const [one, many] = NOUNS[s.kind];
  if (!d.locKeys) d.locKeys = new Map();
  const names = [];
  if (s.kind === "ssh") for (const x of s.deployments) if (x.name.trim() && !listed(names, x.name.trim())) names.push(x.name.trim());
  const scope = (all) => () => {
    s.sync_all_sites = all;
    autoLoadSites(d);
  };
  return {
    title: d.saved ? "Edit server" : "Add server",
    width: s.kind === "ssh" ? "w-640" : "w-540",
    submit: () => saveServer(d),
    body: [
      segmented(`kind-${d.id}`, "Type of server", s.kind, [["iis", "IIS (Windows)"], ["npm", "Nginx Proxy Manager"], ["ssh", "Linux / Docker (SSH)"]], (v) => setKind(d, v)),
      h("div", { class: "gap-top", key: s.kind }, serverFields(d)),
      h("h3", { class: "sub" }, `${sentence(many)} to update`),
      hint(`This limits which ${many} a sync may change. What you get alerts for is set separately below.`),
      h(
        "div",
        { class: "inline", role: "radiogroup", "aria-label": `${sentence(many)} to update` },
        check(`All ${many}`, s.sync_all_sites, scope(true), { radio: `scope-${d.id}` }),
        check(`Only the ${many} I select`, !s.sync_all_sites, scope(false), { radio: `scope-${d.id}` }),
      ),
      s.kind === "npm" && hint("Hosts on Let's Encrypt certificates are renewed by Nginx Proxy Manager and are never changed."),
      !s.sync_all_sites && h("div", { class: "stack gap-top-s" }, s.kind === "ssh" ? chooseLocations(s, names) : chooseSites(d, one, many)),
      h("h3", { class: "sub" }, `${sentence(many)} to monitor`),
      hint(`An unticked ${one} raises no expiry alerts and doesn't count on the Dashboard, so it can expire without warning.`),
      h("div", { class: "gap-top-s" }, monitorSites(d, s.kind === "ssh" ? names : d.known, one, many)),
      s.kind === "ssh" &&
        h("p", { class: "meta gap-top" }, "CertSync connects with this key; the host key is remembered on the first connect. Files are rewritten in place, so Docker single-file mounts keep working, and the old files are kept as timestamped backups."),
      h(
        "div",
        { class: "gap-top", "aria-live": "polite" },
        d.testing ? spinner("Connecting…") : d.test && h("p", { class: `wrap pre ${d.test.ok ? "t-ok" : "t-crit"}` }, d.test.text),
      ),
    ],
    error: d.error,
    foot: [
      btn("Test connection", () => testServer(d), { disabled: d.testing || !s.host.trim() }),
      h("span", { class: "right" }),
      btn("Cancel", () => closeDialog(d)),
      btn("Save", null, { type: "submit", cls: "primary", disabled: d.saving }),
    ],
  };
}

function openHelperDialog(saved) {
  const x = saved ? clone(saved) : { name: "", url: "", token: "", fingerprint: "" };
  openDialog({ kind: "helper", saved: saved ? clone(saved) : null, before: clone(x), x, testing: false, test: null, fetched: false, compared: false, saving: false, error: "" });
}

const tokenAgain = (d) => d.saved && d.x.token === MASK && d.x.url.trim() !== d.saved.url;
const TOKEN_AGAIN = "Enter the pairing token again. The saved one is only used with the old address.";

async function testHelper(d) {
  if (tokenAgain(d)) {
    d.error = TOKEN_AGAIN;
    return render();
  }
  Object.assign(d, { testing: true, test: null, error: "" });
  render();
  try {
    const r = await api("POST", "/api/helpers/test", { ...d.x, name: d.x.name.trim(), url: d.x.url.trim(), fingerprint: d.x.fingerprint.trim() });
    if (!r.ok) d.test = { ok: false, text: readable(r.error || "The helper did not answer.") };
    else if (d.x.fingerprint.trim()) d.test = { ok: true, text: `Connected to ${r.computer || "the helper"}, CertSync Manager ${r.version || "(unknown version)"}.` };
    else {
      Object.assign(d, { fetched: true, compared: false, test: { ok: true, text: "The machine answered. Compare its fingerprint, then press Test again to check the pairing token." } });
      d.x.fingerprint = r.fingerprint || "";
    }
  } catch (e) {
    d.test = { ok: false, text: e.message };
  }
  d.testing = false;
  render();
}

async function saveHelper(d) {
  const x = clone(d.x);
  for (const k of ["name", "url", "fingerprint"]) x[k] = x[k].trim();
  if (!x.name) d.error = "Enter a name for the helper.";
  else if (!/^https:\/\//i.test(x.url)) d.error = "The address starts with https://, e.g. https://win01.example.com:7444";
  else if (!x.token) d.error = "Enter the pairing token shown on the Windows machine.";
  else if (tokenAgain(d)) d.error = TOKEN_AGAIN;
  else if (x.fingerprint.replace(/[^0-9a-f]/gi, "").length !== 64) d.error = "Enter the certificate fingerprint, or leave it blank and press Test to fetch it.";
  else if (d.fetched && !d.compared) d.error = "Compare the fingerprint with the one shown on the Windows machine, then tick the box.";
  else d.error = "";
  if (d.error) return render();
  d.saving = true;
  render();
  try {
    await changeConfig((cfg) => {
      const list = cfg.helpers || (cfg.helpers = []);
      const at = d.saved ? list.findIndex((o) => o.name === d.saved.name) : -1;
      if (d.saved && at < 0) throw new Error(`${d.saved.name} was removed or renamed by someone else.`);
      if (list.some((o, i) => i !== at && ci(o.name, x.name))) throw new Error(`There is already a helper named ${x.name}.`);
      if (at < 0) list.push(x);
      else {
        for (const k of Object.keys(x)) if (!same(x[k], d.before[k])) list[at][k] = x[k];
        for (const s of cfg.servers) if (s.helper === d.saved.name) s.helper = x.name;
      }
    }, "Helper saved");
    closeDialog(d);
  } catch (e) {
    d.error = e.message;
  }
  d.saving = false;
  render();
}

function helperDialog(d) {
  const x = d.x;
  return {
    title: d.saved ? "Edit Windows helper" : "Add Windows helper",
    width: "w-640",
    submit: () => saveHelper(d),
    body: [
      hint("On the Windows machine, open CertSync Manager, go to Settings > Other machines and turn on \"Let a CertSync on another machine manage IIS through this one\". After a restart it shows the address, pairing token and fingerprint to enter here."),
      h(
        "div",
        { class: "gap-top" },
        row("hlp-name", "Name", input({ id: "hlp-name", cls: "w-l", focus: true, value: x.name, placeholder: "e.g. WIN01", set: (v) => (x.name = v) })),
        row("hlp-url", "Address", input({ id: "hlp-url", cls: "w-l", value: x.url, placeholder: "e.g. https://win01.example.com:7444", set: (v) => (x.url = v) })),
        row("hlp-token", "Pairing token", secretInput({ id: "hlp-token", cls: "w-l", value: x.token, set: (v) => (x.token = v) })),
        field(
          "hlp-print",
          "Certificate fingerprint",
          h("textarea", {
            id: "hlp-print",
            class: "input wrap",
            rows: "2",
            spellcheck: "false",
            placeholder: "Leave blank and press Test to fetch it",
            value: x.fingerprint,
            oninput: (e) => {
              x.fingerprint = e.target.value;
              d.fetched = false;
              render();
            },
          }),
        ),
      ),
      d.fetched &&
        h(
          "div",
          { class: "note warn" },
          h("p", null, "This fingerprint came from the machine that answered. Compare it with the one CertSync Manager shows on the Windows machine. If they differ, something else is answering at this address."),
          check("I compared them and they match", d.compared, (v) => (d.compared = v)),
        ),
      h("div", { class: "gap-top", "aria-live": "polite" }, d.testing ? spinner("Connecting…") : d.test && h("p", { class: `wrap ${d.test.ok ? "t-ok" : "t-crit"}` }, d.test.text)),
    ],
    error: d.error,
    foot: [
      btn("Test", () => testHelper(d), { disabled: d.testing || !x.url.trim() }),
      h("span", { class: "right" }),
      btn("Cancel", () => closeDialog(d)),
      btn("Save", null, { type: "submit", cls: "primary", disabled: d.saving }),
    ],
  };
}

function removeHelper(name) {
  const users = (cfg) => cfg.servers.filter((s) => s.helper === name).map(label);
  const inUse = (list) => `${name} is still used by ${list.join(", ")}. Change or remove ${list.length === 1 ? "that server" : "those servers"} first.`;
  const now = users(app.cfg);
  if (now.length) return toast(inUse(now), true);
  confirmThen("Remove helper", `Remove ${name}? Nothing is changed on the Windows machine.`, "Remove", () =>
    attempt(() =>
      changeConfig((cfg) => {
        const list = users(cfg);
        if (list.length) throw new Error(inUse(list));
        cfg.helpers = (cfg.helpers || []).filter((x) => x.name !== name);
      }, "Helper removed"),
    ),
  );
}

function openUserDialog(user) {
  openDialog({ kind: "user", saved: user, name: user ? user.name : "", password: "", readOnly: user ? user.read_only : false, saving: false, error: "" });
}

const tooShort = (password) => (password.length < MIN_PASSWORD ? `Use at least ${MIN_PASSWORD} characters for the password.` : "");

async function saveUser(d) {
  const name = d.name.trim();
  if (!name) d.error = "Enter a user name.";
  else if (!d.saved && app.users && app.users.some((u) => ci(u.name, name))) d.error = `There is already a user named ${name}.`;
  else if (!d.saved || d.password) d.error = tooShort(d.password);
  else d.error = "";
  if (d.error) return render();
  d.saving = true;
  render();
  try {
    await api("POST", "/api/users", { name, password: d.password, read_only: d.readOnly });
    closeDialog(d);
    toast("User saved");
    refreshUser();
    loadUsers();
  } catch (e) {
    d.error = e.message;
  }
  d.saving = false;
  render();
}

function userDialog(d) {
  return {
    title: d.saved ? `Edit ${d.saved.name}` : "Add user",
    submit: () => saveUser(d),
    body: [
      field("usr-name", "User name", input({ id: "usr-name", focus: !d.saved, value: d.name, disabled: !!d.saved, set: (v) => (d.name = v) })),
      field("usr-pass", d.saved ? "New password" : "Password", secretInput({ id: "usr-pass", value: d.password, placeholder: d.saved ? "Blank = keep the current one" : `At least ${MIN_PASSWORD} characters`, set: (v) => (d.password = v) })),
      check("View only", d.readOnly, (v) => (d.readOnly = v)),
      hint("Can see everything here but can't change servers, settings or certificates."),
    ],
    error: d.error,
    foot: [h("span", { class: "right" }), btn("Cancel", () => closeDialog(d)), btn("Save", null, { type: "submit", cls: "primary", disabled: d.saving })],
  };
}

function removeUser(name) {
  confirmThen("Remove user", ci(name, app.user.name) ? `Remove ${name}? That's you, so you'll be signed out.` : `Remove ${name}? They can no longer sign in.`, "Remove", () => post("/api/users/delete", { name }, "User removed").then((ok) => ok && loadUsers()));
}

async function savePassword(d) {
  if (!d.current) d.error = "Enter your current password.";
  else d.error = tooShort(d.next) || (d.next !== d.repeat ? "The new passwords don't match." : "");
  if (d.error) return render();
  d.saving = true;
  render();
  try {
    await api("POST", "/api/password", { current: d.current, new: d.next }, { auth: true });
    closeDialog(d);
    toast("Password changed");
  } catch (e) {
    d.error = e.message;
  }
  d.saving = false;
  render();
}

function passwordField(id, text, value, autocomplete, set, focus) {
  return field(
    id,
    text,
    h("input", {
      id,
      type: "password",
      class: "input",
      autocomplete,
      value,
      "data-focus": focus,
      oninput: (e) => {
        set(e.target.value);
        render();
      },
    }),
  );
}

function passwordDialog(d) {
  return {
    title: "Change password",
    submit: () => savePassword(d),
    body: [
      passwordField("pw-now", "Current password", d.current, "current-password", (v) => (d.current = v), true),
      passwordField("pw-new", `New password (at least ${MIN_PASSWORD} characters)`, d.next, "new-password", (v) => (d.next = v)),
      passwordField("pw-again", "New password again", d.repeat, "new-password", (v) => (d.repeat = v)),
    ],
    error: d.error,
    foot: [h("span", { class: "right" }), btn("Cancel", () => closeDialog(d)), btn("Change password", null, { type: "submit", cls: "primary", disabled: d.saving })],
  };
}

function confirmDialog(d) {
  return {
    title: d.title,
    submit: () => {
      closeDialog(d);
      d.run();
    },
    body: h("p", { class: "ink2 wrap" }, d.text),
    foot: [h("span", { class: "right" }), btn("Cancel", () => closeDialog(d), { focus: true }), btn(d.action, null, { type: "submit", cls: d.danger ? "danger-fill" : "primary" })],
  };
}

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function csrDialog(d) {
  const r = d.request;
  return {
    title: `CSR for ${r.common_name}`,
    width: "w-640",
    dismiss: true,
    submit: () => copyText(r.csr_pem, "CSR copied"),
    body: [
      hint("Send this to the certificate authority (or whoever orders certificates). Add the issued certificate in the Inbox when it comes back; it is matched to this request automatically."),
      h("textarea", { class: "input mono gap-top", rows: "14", readonly: true, "aria-label": "CSR", value: r.csr_pem }),
    ],
    foot: [
      btn("Save as…", () => download(`${r.common_name.replace(/[^a-z0-9.-]/gi, "_")}.csr`, r.csr_pem)),
      h("span", { class: "right" }),
      btn("Close", () => closeDialog(d)),
      btn("Copy", null, { type: "submit", cls: "primary" }),
    ],
  };
}

async function openReview() {
  const d = openDialog({ kind: "review", plan: null, error: "", picked: [], applying: false });
  try {
    const plan = await api("POST", "/api/plan", {});
    if (!plan) throw new Error("CertSync didn't return a plan. Try again.");
    d.picked = plan.changes.map((c) => c.status === "planned");
    d.plan = plan;
  } catch (e) {
    d.error = e.message;
  }
  poll();
  render();
}

async function applyReview(d) {
  const only = d.plan.changes.filter((c, i) => d.picked[i] && c.status === "planned").map((c) => ({ server: c.server, site: c.site, binding: c.binding }));
  if (!only.length || d.applying) return;
  d.applying = true;
  render();
  const ok = await post("/api/run", { job: "sync", only }, `Applying ${only.length} change(s); results appear in Activity`);
  d.applying = false;
  if (ok) closeDialog(d);
  render();
}

function reviewRow(d, c, i) {
  const s = app.state;
  const names = (value) => {
    const found = value && [...s.sources, ...s.certs].find((x) => ci(x.thumbprint, value));
    return found ? found.dns_names.join(", ") : "";
  };
  const planned = c.status === "planned";
  const oldDays = daysLeft(c.old_not_after, serverNow());
  const oldTone = oldDays < 0 ? "t-crit" : oldDays <= 30 ? "t-warn" : "t-muted";
  return {
    key: `${i}|${c.server}|${c.site}|${c.binding}`,
    cells: [
      h("input", {
        type: "checkbox",
        "aria-label": `Update ${c.site} on ${c.server}, ${c.binding}`,
        checked: !!d.picked[i],
        disabled: !planned,
        onchange: (e) => {
          d.picked[i] = e.target.checked;
          render();
        },
      }),
      c.server,
      h("span", { class: "strong" }, c.site),
      h("span", { class: "mono" }, c.binding),
      h(
        "div",
        { class: "stack-s" },
        h("span", { class: "ink2" }, names(c.old_thumbprint)),
        h("div", null, thumb(c.old_thumbprint, 16)),
        c.old_not_after > 0 && h("span", { class: `small ${oldTone}` }, oldDays < 0 ? "Expired" : `Expires in ${days(oldDays)}`),
      ),
      planned
        ? h("div", { class: "stack-s" }, h("span", null, names(c.new_thumbprint)), h("div", null, thumb(c.new_thumbprint, 16)), meta(`Expires ${localTime(c.new_not_after)} · ${c.origin}`))
        : h("div", { class: "stack-s" }, badge(c.status, c.status), h("span", { class: "meta clamp", title: c.detail }, sentence(c.detail))),
    ],
  };
}

function reviewDialog(d) {
  const plan = d.plan;
  const any = !!plan && plan.changes.some((c) => c.status === "planned");
  const count = d.picked.filter(Boolean).length;
  const all = (on) => () => {
    d.picked = plan.changes.map((c) => on && c.status === "planned");
    render();
  };
  let content = spinner("Working out what would change…");
  if (d.error) content = h("p", { class: "t-crit wrap", role: "alert" }, d.error);
  else if (plan && !plan.changes.length) content = [h("p", null, "Everything is up to date. No binding needs a newer certificate."), hint(sentence(plan.message))];
  else if (plan) content = table("t-review", "Planned changes", ["Update", "Server", "Site", "Binding", "Current certificate", "New certificate"], plan.changes.map((c, i) => reviewRow(d, c, i)));
  return {
    title: "Review changes before syncing",
    width: "w-1000",
    submit: () => (any ? applyReview(d) : closeDialog(d)),
    body: [
      hint("Nothing has been changed yet. Untick any binding you want to leave as it is, then apply."),
      any && app.state.dry_run && h("p", { class: "small t-warn" }, "Dry run is on in Settings, so applying will only plan."),
      plan && plan.errors.length > 0 && h("div", { class: "small t-warn wrap" }, plan.errors.slice(0, 6).map((e) => h("p", null, e))),
      h("div", { class: "gap-top", "aria-live": "polite" }, content),
    ],
    foot: [
      any && btn("Select all", all(true)),
      any && btn("Select none", all(false)),
      h("span", { class: "right" }),
      btn(any ? "Cancel" : "Close", () => closeDialog(d)),
      any && btn(`Apply ${count} selected`, null, { type: "submit", cls: "primary", disabled: !count || d.applying }),
    ],
  };
}

const finder = () => ui.dialogs.find((d) => d.kind === "find");

function openFinder() {
  const d = finder();
  if (d) {
    if (ui.dialogs[ui.dialogs.length - 1] === d) focusNext = "#find-query";
    return render();
  }
  if (ui.dialogs.length) return;
  openDialog({ kind: "find", query: "", no: 0, running: false, result: null, error: "", saving: false, scanStarted: 0 });
}

async function runFind(d) {
  if (d.running) return;
  const query = d.query.trim();
  const no = ++d.no;
  Object.assign(d, { result: null, error: "", scanStarted: 0 });
  if (!query) {
    d.error = "Enter a site address";
    return render();
  }
  d.running = true;
  render();
  try {
    const r = await api("POST", "/api/lookup", { query });
    if (d.no === no) d.result = r;
  } catch (e) {
    d.error = e.message;
  }
  d.running = false;
  render();
}

async function finderScan() {
  const sent = serverNow();
  await attempt(async () => {
    await api("POST", "/api/run", { job: "scan" });
    toast("Scan started");
    const d = finder();
    if (d) d.scanStarted = sent;
    poll();
  });
  render();
}

const cn = (dn) => {
  const part = dn.split(",").map((p) => p.trim()).find((p) => p.startsWith("CN="));
  return (part ? part.slice(3) : dn).trim();
};
const monitorPort = (r) => r.monitor_port || r.port;
const portsText = (ports) => `${ports.length === 1 ? "port" : "ports"} ${ports.join(", ")}`;
const isMonitored = (cfg, r) => cfg.endpoints.some((e) => e.port === monitorPort(r) && ci(e.host.trim().replace(/\.+$/, ""), r.host));

const SERVED = { same: ["Serving", "ok"], different: ["Different from live", "warning"], elsewhere: ["Elsewhere", "neutral"] };
const servedBadge = (served) => (Object.hasOwn(SERVED, served) ? SERVED[served] : ["Not checked", "pending"]);
const BINDING_KIND = { host: "Host name", wildcard: "Wildcard host name", default: "Catch-all binding" };

function healthBadge(notAfter, v) {
  const left = daysLeft(notAfter, v.now);
  if (notAfter <= v.now) return badge("expired", "expired");
  if (left <= v.critical) return badge("critical", "critical");
  return left <= v.warn ? badge("warning", "warning") : badge("healthy", "ok");
}

function finderView(d) {
  const s = app.state;
  const r = d.result;
  const servers = (app.cfg && app.cfg.servers) || [];
  const skipped = r ? r.not_searched.map((n) => n.server) : [];
  const checked = s.servers.filter((x) => x.enabled && x.checked > 0 && !skipped.includes(x.name)).map((x) => x.checked);
  const scanning = s.running === "scan";
  const v = {
    now: serverNow(),
    warn: s.warn_days,
    critical: s.critical_days,
    lastScan: checked.length ? Math.min(...checked) : 0,
    scanning,
    scanDone: d.scanStarted > 0 && !scanning && !!s.last_scan && s.last_scan.finished >= d.scanStarted,
    serverAdded: !!r && !!r.suggest_host && servers.some((x) => ci(x.host.trim(), r.suggest_host)),
    known: null,
  };
  if (r && r.known_server && !r.matches.length) {
    const disabled = s.servers.some((x) => x.name === r.known_server && !x.enabled);
    v.known = disabled ? "disabled" : skipped.includes(r.known_server) ? "unsearched" : "searched";
  }
  return v;
}

function findSummary(r, v) {
  const m = r.matches[0];
  const more = r.matches.length - 1;
  const hosted = m && `Hosted on ${m.server}: site ${m.site} (${m.binding})${more > 0 ? ` and ${more} more binding${more === 1 ? "" : "s"}` : ""}`;
  let tag, line, detail;
  if (m && m.served === "different") [tag, line, detail] = [["Different from live", "warning"], "Users get a different certificate from the one bound in IIS", hosted];
  else if (m) [tag, line] = [servedBadge(m.served), hosted];
  else if (r.check_error) [tag, line] = [["Check failed", "error"], `CertSync couldn't run the live check for ${r.host}`];
  else if (!r.addresses.length && r.dns_error) [tag, line] = [["Not resolved", "error"], `${r.host} could not be resolved`];
  else {
    tag = ["Not found", "warning"];
    if (v.known === "disabled") line = `${r.host} points at ${r.known_server}, which is disabled in CertSync`;
    else if (v.known === "unsearched") line = `${r.host} points at ${r.known_server}, which CertSync couldn't search`;
    else if (v.known) line = `${r.host} points at ${r.known_server}, but its last scan has no binding for it${r.port_given ? ` on port ${r.port}` : ""}`;
    else line = "Not found on your servers";
  }
  const stale = m && r.stale.some((x) => x.server === m.server);
  return h(
    "div",
    { class: "note stack-s wrap" },
    h("div", null, badge(...tag)),
    h("p", { class: "strong" }, line),
    detail && h("p", { class: "ink2" }, detail),
    stale && h("p", { class: "t-warn" }, `${m.server}'s last scan failed, so this comes from older data.`),
  );
}

function probeView(p, v) {
  const c = p.cert;
  const head = h(
    "div",
    { class: "inline" },
    h("span", { class: "strong" }, `Port ${p.port}`),
    p.ip && meta(`from ${p.ip}`),
    !p.ok ? badge("no answer", "error") : c && c.not_after > 0 && healthBadge(c.not_after, v),
  );
  let body;
  if (!p.ok) body = h("p", { class: "small t-crit" }, p.error || "The TLS connection failed.");
  else if (!c) body = hint("Connected, but the certificate could not be read.");
  else {
    const left = daysLeft(c.not_after, v.now);
    const when = localTime(c.not_after);
    const expires = c.not_after > 0 ? ` · ${c.not_after <= v.now ? `expired ${when} (${days(-left)} ago)` : `expires ${when} (in ${days(left)})`}` : "";
    body = [
      h("p", { title: c.subject }, c.dns_names.length ? c.dns_names.join(", ") : cn(c.subject)),
      hint(`Issued by ${cn(c.issuer)}${expires}`),
      h("div", { class: "inline" }, meta("Thumbprint"), thumb(c.thumbprint, 40)),
    ];
  }
  return h("div", { class: "stack-s wrap" }, head, body);
}

function addressView(r) {
  const reverse = (ip) => {
    const found = r.reverse.find((x) => x.ip === ip);
    return found && found.name.trim();
  };
  return h(
    "div",
    { class: "stack-s wrap" },
    r.addresses.map((a) => h("div", { class: "inline" }, h("span", { class: "mono" }, a), reverse(a) ? h("span", { class: "ink2", title: "Reverse DNS name" }, reverse(a)) : meta("no reverse name"))),
    r.server_header && h("div", { class: "inline" }, meta("Server header"), h("span", { class: "ink2" }, r.server_header)),
    r.check_error && h("p", { class: "small t-crit" }, r.check_error),
    r.dns_error ? h("p", { class: "small t-crit" }, r.dns_error) : !r.addresses.length && !r.check_error && hint("No addresses found."),
  );
}

function matchRow(m, i) {
  const [text, status] = servedBadge(m.served);
  let cert;
  if (!m.thumbprint && m.ccs) cert = h("span", { title: "IIS picks the certificate from the Centralized Certificate Store by host name" }, "Centralized Certificate Store");
  else cert = h("div", { class: "stack-s" }, m.subject ? h("span", { title: m.subject }, cn(m.subject)) : meta("not in the store"), h("div", { class: "inline" }, thumb(m.thumbprint, 10), m.not_after > 0 && meta(localTime(m.not_after))));
  return {
    key: `${i}|${m.server}|${m.site}|${m.binding}`,
    cells: [
      m.server,
      h("span", { class: "strong" }, m.site),
      h(
        "div",
        { class: "stack-s" },
        h("span", { class: "mono" }, m.binding),
        h("span", { class: "meta", title: m.kind === "default" ? "No host name: this binding answers any name that reaches this address and port" : null }, Object.hasOwn(BINDING_KIND, m.kind) ? BINDING_KIND[m.kind] : "Binding"),
      ),
      cert,
      h("span", { title: m.served === "elsewhere" ? "This server isn't the one this address points to" : null }, badge(text, status)),
    ],
  };
}

function hostedView(r, v) {
  let none = r.port_given ? `No HTTPS binding on your servers serves ${r.host} on port ${r.port}.` : "No HTTPS binding on your servers serves this address.";
  if (r.port_given && r.other_ports.length) none += ` Your servers have bindings for it on ${portsText(r.other_ports)}; search without a port to see them.`;
  const times = r.matches.map((m) => m.scanned).filter((t) => t > 0);
  const scanned = r.matches.length ? (times.length ? Math.min(...times) : 0) : v.lastScan;
  const notes = (name, list) => list.length > 0 && h("p", { class: "small t-warn wrap", title: list.map((n) => `${n.server} (${n.reason})`).join("\n") }, `${name}: ${list.map((n) => `${n.server} (${clip(n.reason, 90)})`).join(", ")}`);
  return [
    r.matches.length ? table("t-find", "Bindings that serve this address", ["Server", "Site", "Binding", "Certificate", "Status"], r.matches.map(matchRow)) : hint(none),
    scanned > 0 && hint(`Based on the last scan, ${relative(scanned, v.now)}.`),
    notes("Not searched", r.not_searched),
    notes("Older data", r.stale),
  ];
}

function certificatesQuery(r) {
  const found = app.state.certs.some((c) => certMatches(c, r.host.toLowerCase()));
  const m = r.matches[0];
  return m && !found && m.thumbprint ? m.thumbprint : r.host;
}

function addSuggested(r) {
  const named = r.reverse.find((x) => x.ip === r.suggest_ip && x.name.trim());
  const name = (named ? named.name.trim() : r.suggest_host).split(".")[0];
  openServerDialog(null, [], { name, host: r.suggest_host }, true);
}

async function monitorAddress(d) {
  const r = d.result;
  d.saving = true;
  render();
  await attempt(async () => {
    await changeConfig((cfg) => {
      if (!isMonitored(cfg, r)) cfg.endpoints.push({ host: r.host, port: monitorPort(r), sni: "" });
    }, "Endpoint added");
    r.monitored = true;
  });
  d.saving = false;
  render();
}

function nextSteps(d, r, v) {
  const step = (text, onclick, why, disabled) => h("div", { class: "inline" }, btn(text, onclick, { disabled }), h("span", { class: "meta grow" }, why));
  const out = [];
  if (r.matches.some((m) => m.served === "different")) {
    out.push(h("p", { class: "t-warn" }, "Users get a different certificate from the one bound in IIS. Something in front of the server (like a load balancer) or another binding may be answering."));
  }
  if (r.matches.length) {
    const show = () => {
      ui.dialogs = [];
      showCertificates(certificatesQuery(r));
    };
    out.push(step("Show in Certificates", show, "Opens the Certificates page filtered to this site."));
  }
  if (r.suggest_host) {
    out.push(h("p", { class: "ink2 wrap" }, "This site is on ", h("span", { class: "strong" }, r.suggest_host), `${r.suggest_ip ? ` (${r.suggest_ip})` : ""}, which isn't in your server list.`));
    if (v.serverAdded) out.push(h("p", { class: "ink2 wrap" }, `${r.suggest_host} is now in your server list.`));
    else if (canEdit()) out.push(step("Add server…", () => addSuggested(r), "Opens the server form filled in. After you save, CertSync scans it; then click Find again."));
  } else if (!r.matches.length && !r.known_server && r.addresses.length && !r.check_error) {
    out.push(h("p", { class: "ink2" }, "Couldn't identify the IIS server behind this address. It may be behind a load balancer, or not run IIS."));
  }
  if (v.known === "disabled") out.push(h("p", { class: "ink2 wrap" }, `This address points at ${r.known_server}, which is disabled. Enable it in Servers to search its bindings.`));
  if (v.known === "unsearched") out.push(h("p", { class: "ink2 wrap" }, `This address points at ${r.known_server}, but it has no completed scan to search.`));
  if (v.known === "searched") {
    const target = r.port_given ? `${r.host} on port ${r.port}` : r.host;
    const other = r.port_given && r.other_ports.length ? ` Your servers have bindings for ${r.host} on ${portsText(r.other_ports)}.` : "";
    out.push(h("p", { class: "ink2 wrap" }, `This address points at ${r.known_server}, but its last scan has no binding for ${target}.${other}`));
  }
  if (canEdit() && (v.known === "unsearched" || v.known === "searched")) out.push(step("Scan now", finderScan, "Checks every server again; then click Find again.", v.scanning));
  if (d.scanStarted) {
    if (v.scanning) out.push(spinner("Scanning… Click Find again when it finishes."));
    else out.push(h("p", { class: "ink2" }, v.scanDone ? "The scan has finished. Click Find to look again." : "Scan started. Click Find again when it finishes."));
  }
  if (!r.addresses.length && r.dns_error && !r.check_error) {
    out.push(h("p", { class: "ink2" }, "Check the address, and that the machine CertSync runs on can resolve it, then click Find again."));
    return out;
  }
  const port = monitorPort(r);
  const address = `${r.host.includes(":") ? `[${r.host}]` : r.host}:${port}`;
  if (r.monitored) out.push(step("Already monitored", null, `${address} is already a TLS endpoint, checked for expiry on every scan.`, true));
  else if (canEdit()) out.push(step("Monitor this address", () => monitorAddress(d), `Adds ${address}${port !== r.port ? " (the only port it's bound on)" : ""} as a TLS endpoint, checked for expiry on every scan.`, d.saving));
  return out;
}

function findDialog(d) {
  const r = d.result;
  const v = finderView(d);
  return {
    title: "Find a site",
    width: "w-960",
    dismiss: true,
    submit: () => runFind(d),
    body: [
      hint("Shows the certificate a site serves now, where it's hosted, and which IIS binding serves it. Nothing is changed."),
      h("label", { class: "ink2 gap-top", for: "find-query" }, "Site address"),
      h(
        "div",
        { class: "inline" },
        h("div", { class: "grow" }, input({ id: "find-query", focus: true, value: d.query, placeholder: "e.g. shop.example.com or https://shop.example.com:8443", set: (x) => (d.query = x) })),
        btn("Find", null, { type: "submit", cls: "primary", disabled: d.running }),
      ),
      h("div", { class: "gap-top", "aria-live": "polite" }, d.running && spinner("Looking up…"), d.error && h("p", { class: "t-crit wrap" }, d.error), r && findSummary(r, v)),
      r && [
        h("h3", { class: "sub" }, "Certificate users get"),
        !r.probes.length && hint(!r.addresses.length && !r.check_error ? "Not checked, because the address did not resolve." : "Not checked."),
        h("div", { class: "stack" }, r.probes.map((p) => probeView(p, v))),
        h("h3", { class: "sub" }, "Address"),
        addressView(r),
        h("h3", { class: "sub" }, "In IIS"),
        hostedView(r, v),
        h("h3", { class: "sub" }, "Next steps"),
        h("div", { class: "stack" }, nextSteps(d, r, v)),
      ],
    ],
    foot: [r && meta(`Checked ${localTime(r.checked, true)}`), h("span", { class: "right" }), btn("Close", () => closeDialog(d))],
  };
}

const readPath = (obj, path) => path.split(".").reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), obj);

function writePath(obj, path, value) {
  const keys = path.split(".");
  const last = keys.pop();
  let at = obj;
  for (const k of keys) at = at[k] || (at[k] = {});
  at[last] = value;
}

const setting = (path) => (Object.hasOwn(ui.edits, path) ? ui.edits[path] : readPath(app.cfg, path));

function edit(path, value) {
  if (same(value, readPath(app.cfg, path))) delete ui.edits[path];
  else ui.edits[path] = value;
}

const acmeBuffers = () => ui.acme || app.cfg.source.acme.certs.map((a) => ({ name: a.name, domains: a.domains.join(", "), webroots: a.webroots.join("\n") }));
const acmeCerts = () => acmeBuffers().map((a) => ({ name: a.name.trim(), domains: splitList(a.domains), webroots: a.webroots.split("\n").map((x) => x.trim()).filter(Boolean) }));
const settingsDirty = () => !!app.cfg && (Object.keys(ui.edits).some((p) => !same(ui.edits[p], readPath(app.cfg, p))) || (!!ui.acme && !same(acmeCerts(), app.cfg.source.acme.certs)));

function revertSettings() {
  Object.assign(ui, { edits: {}, drafts: {}, acme: null });
  render();
}

async function saveSettings(sure) {
  const risky = ["access.enabled", "access.listen", "access.https", "access.cert_path", "access.key_path"].some((p) => Object.hasOwn(ui.edits, p));
  if (risky && sure !== true) {
    const off = setting("access.enabled") === false;
    confirmThen(
      "Change browser access",
      off
        ? "This turns off the page you are using. After CertSync restarts, you can only turn it on again in its configuration file or in the desktop app."
        : "After CertSync restarts, this page is served with the new address and HTTPS settings. If they're wrong, you won't be able to open it again until they're corrected in the configuration file or the desktop app.",
      "Save anyway",
      () => saveSettings(true),
    );
    return;
  }
  ui.saving = true;
  render();
  await attempt(async () => {
    const edits = { ...ui.edits };
    const acme = ui.acme && acmeCerts();
    await changeConfig((cfg) => {
      for (const path of Object.keys(edits)) writePath(cfg, path, edits[path]);
      if (acme) cfg.source.acme.certs = acme;
    }, "Settings saved");
    revertSettings();
  });
  ui.saving = false;
  render();
}

const settingId = (path) => `set-${path.replace(/[._]/g, "-")}`;
const setText = (path, name, placeholder) => row(settingId(path), name, input({ id: settingId(path), cls: "w-l", value: setting(path), placeholder, set: (v) => edit(path, v) }));
const setSecret = (path, name) => row(settingId(path), name, secretInput({ id: settingId(path), cls: "w-s", value: setting(path), set: (v) => edit(path, v) }));
const setNum = (path, name, min, max, ...extra) => row(settingId(path), name, numInput({ id: settingId(path), value: setting(path), min, max, set: (v) => edit(path, v) }), ...extra);
const setCheck = (path, name, o) => h("div", null, check(name, setting(path), (v) => edit(path, v), o));
const setSelect = (path, name, options) => row(settingId(path), name, select({ id: settingId(path), value: setting(path), options, set: (v) => edit(path, v) }));

function sourceCard() {
  const kind = setting("source.kind");
  const directory = setting("source.acme.directory");
  const known = directory === LETSENCRYPT || directory === LE_STAGING;
  const changeAcme = (change) => {
    ui.acme = clone(acmeBuffers());
    change(ui.acme);
    render();
  };
  const views = {
    none: () => hint("CertSync only scans and alerts. No bindings are changed."),
    folder: () => [
      setText("source.folder.path", "Drop folder or share (optional)", isLinux() ? "e.g. /mnt/certs" : "e.g. \\\\fileserver\\certs$"),
      setSecret("source.folder.password", "Default password"),
      hint("Files added in the Inbox are always used. Accepts .pfx/.p12, .crt/.cer/.pem with a .key, .p7b and .zip. Per-file passwords go in 'name.pfx.password' or a 'password.txt' next to the files."),
    ],
    acme: () => [
      row(
        "set-ca",
        "Certificate authority",
        select({
          id: "set-ca",
          value: known ? directory : "custom",
          options: [[LETSENCRYPT, "Let's Encrypt"], [LE_STAGING, "Let's Encrypt (staging, for testing)"], ["custom", "Custom ACME directory"]],
          set: (v) => edit("source.acme.directory", v === "custom" ? "https://" : v),
        }),
      ),
      !known && setText("source.acme.directory", "Directory URL", "e.g. https://acme.example.com/directory"),
      setText("source.acme.email", "Account email", "e.g. ops@example.com"),
      setNum("source.acme.renew_days", "Renew when fewer than (days)", 1, 180),
      row(null, "", setCheck("source.acme.accept_tos", "I accept the certificate authority's terms of service")),
      hint("Uses the HTTP-01 challenge written into each webroot, so the domain must reach that IIS site on port 80. Wildcards are not supported."),
      acmeBuffers().map((a, i) =>
        h(
          "div",
          { class: "box", role: "group", "aria-label": a.name || `ACME certificate ${i + 1}` },
          row(`acme-${i}-name`, "Name", input({ id: `acme-${i}-name`, cls: "w-l", value: a.name, placeholder: "e.g. shop", set: (v) => changeAcme((l) => (l[i].name = v)) })),
          row(`acme-${i}-domains`, "Domains", input({ id: `acme-${i}-domains`, cls: "w-l", value: a.domains, placeholder: "e.g. shop.example.com, www.shop.example.com", set: (v) => changeAcme((l) => (l[i].domains = v)) })),
          row(
            `acme-${i}-roots`,
            "Webroots (one per line)",
            h("textarea", { id: `acme-${i}-roots`, class: "input w-l", rows: "2", spellcheck: "false", value: a.webroots, placeholder: isLinux() ? "e.g. /srv/www/shop" : "e.g. \\\\web01\\c$\\inetpub\\wwwroot", oninput: (e) => changeAcme((l) => (l[i].webroots = e.target.value)) }),
          ),
          btn("Remove", () => changeAcme((l) => l.splice(i, 1)), { cls: "danger" }),
        ),
      ),
      h("div", { class: "gap-top" }, btn("Add ACME certificate", () => changeAcme((l) => l.push({ name: "", domains: "", webroots: "" })))),
    ],
    master: () => {
      const names = app.cfg.servers.map(label);
      const now = setting("source.master.server");
      const options = [...(now ? [] : [["", "choose…"]]), ...(now && !names.includes(now) ? [[now, now]] : []), ...names.map((n) => [n, n])];
      return [
        setSelect("source.master.server", "Master server", options),
        row(null, "", setCheck("source.master.only_bound", "Only certificates bound in IIS on the master")),
        hint("Certificates with exportable private keys are exported from the master and pushed to every other server whose bindings they cover."),
      ];
    },
  };
  return h(
    "div",
    { class: "card" },
    segmented("source-kind", "Certificate source", kind, [["none", "None (monitor only)"], ["folder", "Certificate folder"], ["acme", "ACME / Let's Encrypt"], ["master", "Master IIS server"]], (v) => edit("source.kind", v)),
    h("div", { class: "gap-top", key: kind }, (views[kind] || views.none)()),
    kind !== "none" &&
      h(
        "div",
        { class: "gap-top" },
        setCheck("general.use_installed_certs", "Also use newer certificates already installed on each server", {
          title: "Rebinds a site to a newer certificate that is already in that server's store, even if its private key can't be exported",
        }),
      ),
  );
}

function scheduleCard() {
  return h(
    "div",
    { class: "card" },
    setNum("general.interval_minutes", "Run every (minutes)", 5, 1440),
    setNum("general.warn_days", "Warn when fewer than (days)", 1, 365),
    setNum("general.critical_days", "Critical when fewer than (days)", 0, 365),
    setText("general.store", "Certificate store (LocalMachine)", "e.g. My"),
    setNum("general.parallelism", "Servers in parallel", 1, 64),
    setNum("general.timeout_seconds", "Per-server timeout (seconds)", 10, 3600),
    setNum("general.iis_backups", "IIS config backups to keep", 0, 100),
    setCheck("general.auto_sync", "Sync automatically on schedule"),
    setCheck("general.dry_run", "Dry run (plan only, change nothing)"),
    setCheck("general.verify_after_deploy", "Verify each site serves the new certificate after a change"),
    setCheck("general.auto_rollback", "Roll back automatically if verification fails", { disabled: !setting("general.verify_after_deploy") }),
    setCheck("general.remove_old_certs", "Remove replaced certificates from the store (rollback is then impossible)"),
    setCheck("general.exportable_keys", "Import private keys as exportable"),
    setCheck("general.alert_unbound_certs", "Also report expiring certificates not bound in IIS"),
    h(
      "div",
      { class: "gap-top" },
      field(
        "set-post",
        "Post-deploy PowerShell (runs on the server after a change; $Thumbprint and $Updated are set)",
        h("textarea", {
          id: "set-post",
          class: "input mono",
          rows: "3",
          spellcheck: "false",
          value: setting("general.post_deploy_script"),
          placeholder: "# e.g. Restart-WebAppPool -Name 'MyPool'",
          oninput: (e) => {
            edit("general.post_deploy_script", e.target.value);
            render();
          },
        }),
      ),
    ),
  );
}

function alertCards() {
  const to = Object.hasOwn(ui.drafts, "to") ? ui.drafts.to : setting("alerts.email.to").join(", ");
  const setTo = (v) => {
    ui.drafts.to = v;
    edit("alerts.email.to", splitList(v));
  };
  const group = (path, title, body) => h("div", { class: "card" }, setCheck(path, title, { strong: true }), body && h("fieldset", { disabled: !setting(path) }, h("legend", { class: "vh" }, title), body));
  return [
    h(
      "div",
      { class: "card" },
      setSelect("alerts.min_level", "Notify for", [["info", "Info and above (includes every update)"], ["warning", "Warning and above"], ["critical", "Critical only"]]),
      setNum("alerts.renotify_hours", "Repeat unacknowledged alerts every (hours, 0 = never)", 0, 720),
    ),
    h(
      "div",
      { class: "cols2 gap-top" },
      group("alerts.email.enabled", "Email (SMTP)", [
        setText("alerts.email.smtp_host", "SMTP host", "e.g. smtp.corp.local"),
        setNum("alerts.email.port", "Port", 1, 65535, setCheck("alerts.email.use_ssl", "TLS")),
        setText("alerts.email.from", "From", "e.g. certsync@corp.local"),
        row("set-to", "To (comma separated)", input({ id: "set-to", cls: "w-l", value: to, placeholder: "e.g. ops@corp.local", set: setTo })),
        setText("alerts.email.username", "Username", "Optional"),
        setSecret("alerts.email.password", "Password"),
      ]),
      h(
        "div",
        { class: "stack" },
        group("alerts.webhook.enabled", "Webhook", [
          row(null, "Type", segmented("webhook-kind", "Webhook type", setting("alerts.webhook.kind"), [["teams", "Teams"], ["slack", "Slack"], ["generic", "Generic JSON"]], (v) => edit("alerts.webhook.kind", v))),
          setSecret("alerts.webhook.url", "URL"),
        ]),
        !isLinux() && group("alerts.event_log.enabled", "Windows Event Log", hint("Application log, source \"CertSync Manager\", event IDs 1000 / 2000 / 3000.")),
        group("alerts.report.enabled", "HTML / JSON report after every scan", setText("alerts.report.directory", "Folder", isLinux() ? "Blank = data folder/reports" : "Blank = data folder\\reports")),
      ),
    ),
  ];
}

function helpersCard() {
  const used = (name) => app.cfg.servers.filter((s) => s.helper === name).map(label);
  return h(
    "div",
    { class: "card" },
    helpers().map((x) =>
      h(
        "div",
        { key: x.name, class: "ep" },
        h("span", { class: "strong wrap" }, x.name),
        h("span", { class: "mono wrap" }, x.url),
        meta(used(x.name).length ? `used by ${used(x.name).join(", ")}` : "not used yet"),
        !x.fingerprint && h("span", { class: "small t-warn" }, "no fingerprint saved"),
        canEdit() &&
          h("span", { class: "right inline" }, btn("Edit", () => openHelperDialog(x), { cls: "sm", aria: `Edit helper ${x.name}` }), btn("Remove", () => removeHelper(x.name), { cls: "danger", aria: `Remove helper ${x.name}` })),
      ),
    ),
    !helpers().length && hint("No helpers yet."),
    canEdit() && h("div", { class: "gap-top" }, btn("Add helper", () => openHelperDialog(null), { icon: "add" })),
  );
}

function thisHelperCard() {
  return h(
    "div",
    { class: "card" },
    setCheck("helper.enabled", "Let a CertSync on another machine manage IIS through this one", { strong: true }),
    setText("helper.listen", "Listen address", "e.g. 0.0.0.0:7444"),
    setSecret("helper.token", "Pairing token"),
    hint("Whoever has the pairing token can change IIS certificates here and on the servers this machine reaches. The desktop app shows it, with the address and fingerprint, under Settings > Other machines. To replace it, clear the field and save. Changes apply after restarting CertSync."),
  );
}

function accessCard() {
  const https = setting("access.https");
  return h(
    "div",
    { class: "card" },
    setCheck("access.enabled", "Use CertSync in a browser", { strong: true }),
    setText("access.listen", "Listen address", "e.g. 0.0.0.0:7443"),
    setSelect("access.https", "HTTPS", [["auto", "Own certificate"], ["files", "Certificate files"], ["off", "Off"]]),
    https === "auto" && hint("Browsers show a warning for CertSync's own certificate. Compare its fingerprint with the one in the CertSync log, or use certificate files."),
    https === "files" && [setText("access.cert_path", "Certificate file", "PEM, with the chain"), setText("access.key_path", "Key file", "PEM, without a password")],
    https === "off" && h("p", { class: "small t-warn" }, "Passwords and certificates would cross the network unencrypted. Only for use behind a proxy that adds HTTPS."),
    h("p", { class: "note warn gap-top" }, "Changes apply after restarting CertSync. Turning this off or changing the address can lock you out of this page."),
  );
}

function usersCard() {
  if (!app.users) return h("div", { class: "card" }, spinner("Loading…"));
  const rows = app.users.map((u) => ({
    key: u.name,
    cells: [
      h("span", null, h("span", { class: "strong" }, u.name), ci(u.name, app.user.name) && meta(" (you)")),
      u.read_only ? "View only" : "Full access",
      h("div", { class: "actions" }, btn("Edit", () => openUserDialog(u), { cls: "sm", aria: `Edit user ${u.name}` }), btn("Remove", () => removeUser(u.name), { cls: "danger", aria: `Remove user ${u.name}` })),
    ],
  }));
  return h("div", { class: "card" }, table("t-users", "Users", ["User", "Access", ""], rows), h("div", { class: "gap-top" }, btn("Add user", () => openUserDialog(null), { icon: "add" })));
}

function pageSettings() {
  const head = [
    pageHead("Settings", "How CertSync runs, where certificates come from, and who gets told."),
    h("h2", { class: "sub" }, "Appearance"),
    h("div", { class: "card gap-top" }, row(null, "Theme", segmented("theme-settings", "Theme", app.theme, THEMES, setTheme))),
  ];
  if (!app.cfg) return [head, h("div", { class: "gap-top" }, spinner("Loading…"))];
  return [
    head,
    h(
      "fieldset",
      { disabled: !canEdit() },
      h("legend", { class: "vh" }, "Settings"),
      section("Certificate source"),
      sourceCard(),
      section("Schedule & behaviour"),
      scheduleCard(),
      section("Alerts"),
      alertCards(),
      section("Windows helpers", isLinux() ? "CertSync on Linux manages IIS through CertSync Manager running on a Windows machine that can reach the IIS servers." : "Other Windows machines running CertSync Manager that can reach IIS servers this one can't.", "helpers"),
      helpersCard(),
      !isLinux() && app.cfg.helper && [section("This machine as a helper", "For a CertSync Manager on Linux or in Docker that needs to manage IIS servers."), thisHelperCard()],
      app.cfg.access && [section("Browser access"), accessCard()],
    ),
    canEdit() && [section("Users", "People who can sign in to this page."), usersCard()],
  ];
}

const THEMES = [["system", "Auto"], ["light", "Light"], ["dark", "Dark"]];

const NAV = [
  ["dashboard", "home", "Dashboard"],
  ["certificates", "cert", "Certificates"],
  ["inbox", "inbox", "Inbox"],
  ["servers", "server", "Servers"],
  ["alerts", "alert", "Alerts"],
  ["activity", "history", "Activity"],
  ["settings", "settings", "Settings"],
];

async function signOut() {
  ui.pop = null;
  try {
    await api("POST", "/api/logout", {}, { auth: true });
  } catch (e) {
    if (e.status !== 401) return report(e);
  }
  resetSession("");
  render();
}

function resetSession(user) {
  ui = freshUi();
  toasts.forEach((t) => clearTimeout(t.timer));
  toasts = [];
  clearTimeout(pollTimer);
  Object.assign(app, { screen: "login", user: null, lastUser: null, state: null, cfg: null, inbox: null, requests: null, users: null, audit: null, auditError: "" });
  app.gate = { code: "", user, password: "", repeat: "", error: "", busy: false, note: "" };
  focusNext = user ? "#g-pass" : "#g-user";
}

function sideView() {
  const open = app.state ? app.state.open_alerts : 0;
  const rail = railQuery.matches;
  const popButton = (key) => ({ "aria-expanded": String(!!ui.pop && ui.pop.key === key), onclick: (e) => togglePop(e, { key, kind: key }) });
  return h(
    "div",
    { class: `side ${ui.drawer ? "open" : ""}`, id: "side" },
    h("div", { class: "brand", title: rail && "CertSync Manager" }, icon("shield"), h("span", { class: "lbl" }, "CertSync Manager")),
    h(
      "nav",
      { class: "nav", "aria-label": "Pages" },
      NAV.map(([page, glyph, name]) =>
        h(
          "a",
          { key: page, href: `#/${page}`, "aria-current": app.route.page === page ? "page" : null, title: rail && name },
          icon(glyph),
          h("span", { class: "lbl" }, name),
          page === "alerts" && open > 0 && h("span", { class: "count" }, open, h("span", { class: "vh" }, " open")),
        ),
      ),
    ),
    h(
      "div",
      { class: "side-foot" },
      h("div", { class: "wide-only" }, segmented("theme", "Theme", app.theme, THEMES, setTheme)),
      h("button", { type: "button", class: "icon-btn rail-only", title: "Theme", "aria-label": "Theme", ...popButton("theme") }, icon(document.documentElement.dataset.theme === "dark" ? "moon" : "sun")),
      h(
        "button",
        { type: "button", class: "who", title: rail && app.user.name, "aria-label": `Signed in as ${app.user.name}${app.user.read_only ? ", view only" : ""}`, ...popButton("user") },
        icon("user"),
        h("span", { class: "strong cut lbl" }, app.user.name),
        app.user.read_only && h("span", { class: "pill-tag lbl" }, "View only"),
      ),
      app.state && h("div", { class: "meta wide-only wrap" }, `v${app.state.version} · ${app.state.computer}`),
    ),
  );
}

function topView() {
  const s = app.state;
  let status = "Loading…";
  let dot = h("span", { class: "dot t-muted" });
  if (!app.connected) [status, dot] = ["Not connected. Trying again…", h("span", { class: "dot t-crit" })];
  else if (s && s.running) [status, dot] = [`Running ${s.running}…`, h("span", { class: "spin" })];
  else if (s) [status, dot] = [`Idle · next run ${relative(s.next_run, s.now)}${s.dry_run ? " · dry run is on" : ""}`, h("span", { class: "dot t-ok" })];
  const drawer = () => {
    ui.drawer = !ui.drawer;
    if (ui.drawer) focusNext = ".nav a[aria-current]";
    render();
  };
  return h(
    "div",
    { class: "top" },
    h("button", { type: "button", class: "icon-btn menu-btn", "aria-label": "Menu", "aria-expanded": String(ui.drawer), "aria-controls": "side", onclick: drawer }, icon("menu"), s && s.open_alerts > 0 && h("span", { class: "dot" })),
    h("div", { class: "status" }, dot, h("span", { class: "cut", title: status }, status)),
    app.user.read_only && h("span", { class: "pill-tag", title: "Your account can look but not change anything" }, "View only"),
    btn("Find a site…", openFinder, { icon: "globe", cls: "find", disabled: !s, title: "Find which server and certificate serve a site (Ctrl+K)" }),
    canEdit() && btn("Scan", () => post("/api/run", { job: "scan" }, "Scan started"), { icon: "scan", disabled: !s, title: "Check every server and endpoint now" }),
    canEdit() && btn("Sync now…", openReview, { icon: "sync", cls: "primary", disabled: !s, title: "See which bindings would change and choose which to update" }),
  );
}

function saveBar() {
  const dirty = settingsDirty();
  return h(
    "div",
    { class: "savebar" },
    h("span", { class: dirty ? "t-warn" : "meta", role: "status" }, dirty ? "Unsaved changes" : "All changes saved"),
    h("span", { class: "right" }),
    btn("Revert", revertSettings, { disabled: !dirty || ui.saving }),
    btn("Save settings", saveSettings, { cls: "primary", disabled: !dirty || ui.saving }),
  );
}

function popView() {
  const p = ui.pop;
  const item = (key, text, run, on) => h("button", { key, type: "button", class: "menu-item", onclick: run, "aria-pressed": on === undefined ? null : String(on) }, text);
  const views = {
    site: () => sitePopView(p.site),
    theme: () => THEMES.map(([v, text]) => item(v, text, () => (closePop(true), setTheme(v)), app.theme === v)),
    user: () => [item("password", "Change password…", () => openDialog({ kind: "password", current: "", next: "", repeat: "", saving: false, error: "" })), item("out", "Sign out", signOut)],
    alerts: () => [item("clear", "Clear acknowledged and resolved", () => (closePop(true), post("/api/alerts/clear", {}, "Cleared"))), item("test", "Send test alert", testAlert)],
  };
  return h("div", { key: `pop ${p.key}`, class: `pop ${p.kind === "site" ? "site" : "menu"}`, tabindex: "-1", role: "group", "aria-label": p.kind === "site" ? p.site.name : "Menu" }, views[p.kind]());
}

function toastList(on) {
  return h(
    "div",
    { key: "toasts", class: "toasts", "aria-live": "polite", role: "status" },
    on &&
      toasts.map((t) =>
        h(
          "div",
          { key: t.id, class: "toast", "data-toast": t.id },
          h("span", { class: t.error ? "t-crit" : "t-ok" }, icon(t.error ? "warning" : "check")),
          h("p", null, t.error && h("span", { class: "vh" }, "Error: "), t.text),
          t.error && btn("Copy", () => copyText(t.text, "Copied"), { cls: "sm" }),
          h("button", { type: "button", class: "icon-btn", "aria-label": "Dismiss", onclick: () => dropToast(t) }, icon("close")),
        ),
      ),
  );
}

const DIALOGS = { confirm: confirmDialog, server: serverDialog, helper: helperDialog, user: userDialog, password: passwordDialog, csr: csrDialog, review: reviewDialog, find: findDialog };

function dialogView(d, top) {
  const v = DIALOGS[d.kind](d);
  const close = () => isOpen(d) && closeDialog(d);
  return h(
    "dialog",
    {
      key: `dialog ${d.id}`,
      class: `dlg ${v.width || ""}`,
      "aria-labelledby": `dlg-${d.id}`,
      oncancel: (e) => {
        if (e.target.tagName !== "DIALOG") return;
        e.preventDefault();
        close();
      },
      onclose: () => app.screen === "main" && close(),
      onmousedown: (e) => {
        if (v.dismiss && e.target === e.currentTarget) close();
      },
    },
    h(
      "form",
      {
        novalidate: true,
        onsubmit: (e) => {
          e.preventDefault();
          v.submit();
        },
      },
      h("div", { class: "dlg-head" }, h("h2", { id: `dlg-${d.id}`, class: "wrap" }, v.title)),
      h("div", { class: "dlg-body" }, v.body, h("div", { role: "alert" }, v.error && h("p", { class: "t-crit wrap gap-top", "data-error": "" }, v.error))),
      h("div", { class: "dlg-foot" }, v.foot),
    ),
    toastList(top),
  );
}

const PAGE_VIEWS = { dashboard: pageDashboard, certificates: pageCertificates, inbox: pageInbox, servers: pageServers, alerts: pageAlerts, activity: pageActivity, settings: pageSettings };

function mainView() {
  const { page } = app.route;
  const toMain = () => document.getElementById("main").focus();
  return [
    h(
      "div",
      { key: "shell", class: "shell" },
      h("button", { type: "button", class: "btn skip", onclick: toMain }, "Skip to content"),
      sideView(),
      h("div", { class: `scrim ${ui.drawer ? "open" : ""}`, onclick: () => ((ui.drawer = false), render()) }),
      h(
        "div",
        { class: "col" },
        topView(),
        h("main", { id: "main", class: `main ${toasts.some((t) => t.error) ? "room" : ""}`, tabindex: "-1" }, ui.busy && h("div", { class: "busy", role: "status" }, h("span", { class: "spin" }), ui.busy), h("div", { key: page }, app.state ? PAGE_VIEWS[page](app.state) : spinner("Loading…"))),
        page === "settings" && canEdit() && app.state && app.cfg && saveBar(),
      ),
    ),
    ui.pop && popView(),
    app.state && ui.dialogs.map((d, i) => dialogView(d, i === ui.dialogs.length - 1)),
    ui.dragging && h("div", { key: "drop", class: "drop", "aria-hidden": "true" }, "Drop files to add them to the Inbox"),
  ];
}

function gate(title, wide, submit, ...body) {
  const s = app.session;
  const secure = s && (s.https || ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname));
  return h(
    "main",
    { key: title, class: "gate" },
    h(
      "form",
      {
        class: `panel ${wide ? "wide" : ""}`,
        novalidate: true,
        onsubmit: (e) => {
          e.preventDefault();
          if (!app.gate.busy) submit();
        },
      },
      h("div", { class: "logo" }, icon("shield"), "CertSync Manager"),
      h("h1", null, title),
      s && s.computer && hint(s.computer),
      ...body,
      s && !secure && h("p", { class: "note warn small" }, "This connection isn't encrypted, so others on the network could read your password. Use the https:// address if there is one."),
    ),
  );
}

async function enter(path, body) {
  const g = app.gate;
  g.busy = true;
  g.error = "";
  render();
  try {
    const r = await api("POST", path, body, { auth: true });
    if (app.lastUser && !ci(app.lastUser, r.user.name)) resetSession("");
    start(r.user);
  } catch (e) {
    g.error = e.message;
    g.password = "";
    g.repeat = "";
    focusNext = path === "/api/login" ? "#g-pass" : "#g-code";
    if (path === "/api/setup") {
      const session = await api("GET", "/api/session").catch(() => null);
      if (session && !session.setup) {
        app.session = session;
        app.screen = "login";
        g.error = "";
        g.note = "CertSync has already been set up. Sign in with the user that was created.";
        focusNext = "#g-user";
      }
    }
  }
  g.busy = false;
  render();
}

function gateText(id, text, prop, autocomplete, focus) {
  return field(id, text, input({ id, value: app.gate[prop], autocomplete, focus, set: (v) => (app.gate[prop] = v) }));
}

const gateError = () => h("div", { role: "alert" }, app.gate.error && h("p", { class: "t-crit wrap" }, app.gate.error));

function loginView() {
  const g = app.gate;
  return gate(
    "Sign in",
    false,
    () => {
      if (!g.user.trim() || !g.password) {
        g.error = "Enter your user name and password.";
        return render();
      }
      return enter("/api/login", { user: g.user.trim(), password: g.password });
    },
    g.note && h("p", { class: "note small" }, g.note),
    h("div", { class: "gap-top" }, gateText("g-user", "User name", "user", "username", !g.user), passwordField("g-pass", "Password", g.password, "current-password", (v) => (g.password = v), !!g.user)),
    gateError(),
    btn(g.busy ? "Signing in…" : "Sign in", null, { type: "submit", cls: "primary", disabled: g.busy }),
  );
}

function setupView() {
  const g = app.gate;
  return gate(
    "Set up CertSync Manager",
    true,
    () => {
      if (!g.code.trim()) g.error = "Enter the setup code.";
      else if (!g.user.trim()) g.error = "Choose a user name.";
      else g.error = tooShort(g.password) || (g.password !== g.repeat ? "The passwords don't match." : "");
      return g.error ? render() : enter("/api/setup", { code: g.code.trim(), user: g.user.trim(), password: g.password });
    },
    h("p", { class: "gap-top" }, "Create the first user. To show that you run this server, enter its setup code."),
    h(
      "div",
      { class: "note small stack-s" },
      h("p", null, "In Docker: run ", h("code", null, "docker logs <container>"), "."),
      h("p", null, "On Windows: open CertSync Manager and go to Settings > Other machines."),
      h("p", null, "In a terminal: ", h("code", null, "certsyncmgr run"), " prints it when it starts."),
    ),
    gateText("g-code", "Setup code", "code", "off", true),
    gateText("g-user", "User name", "user", "username"),
    passwordField("g-pass", `Password (at least ${MIN_PASSWORD} characters)`, g.password, "new-password", (v) => (g.password = v)),
    passwordField("g-again", "Password again", g.repeat, "new-password", (v) => (g.repeat = v)),
    gateError(),
    btn(g.busy ? "Creating…" : "Create user and sign in", null, { type: "submit", cls: "primary", disabled: g.busy }),
  );
}

function view() {
  if (app.screen === "main") return mainView();
  if (app.screen === "login") return loginView();
  if (app.screen === "setup") return setupView();
  if (app.screen === "error") {
    return gate("CertSync isn't answering", false, begin, h("p", { class: "wrap gap-top" }, app.error), btn("Try again", null, { type: "submit", cls: "primary" }));
  }
  return h("div", { key: "loading", class: "gate" }, spinner("Loading…"));
}

function placePop() {
  const el = document.querySelector(".pop");
  if (!el || !ui.pop) return;
  const { anchor } = ui.pop;
  if (!anchor.isConnected) {
    ui.pop = null;
    render();
    return;
  }
  const a = anchor.getBoundingClientRect();
  const { offsetWidth: w, offsetHeight: hgt } = el;
  const right = a.left + w > innerWidth - 8;
  const below = a.bottom + 6 + hgt <= innerHeight - 8 || a.top < hgt + 14;
  el.style.left = `${Math.max(8, Math.min(right ? a.right - w : a.left, innerWidth - w - 8))}px`;
  el.style.top = `${Math.max(8, Math.min(below ? a.bottom + 6 : a.top - hgt - 6, innerHeight - hgt - 8))}px`;
}

function pageTitle() {
  if (app.screen === "login") return "Sign in · CertSync Manager";
  if (app.screen !== "main") return "CertSync Manager";
  const [, , name] = NAV.find(([page]) => page === app.route.page);
  return `${app.state && app.state.open_alerts ? `(${app.state.open_alerts}) ` : ""}${name} · CertSync Manager`;
}

let root = null;
let queued = false;

function render() {
  if (queued || !root) return;
  queued = true;
  queueMicrotask(draw);
}

function draw() {
  queued = false;
  const active = document.activeElement;
  const hadError = !!document.querySelector("[data-error]");
  patchKids(root, h("div", null, view(), !ui.dialogs.length || app.screen !== "main" ? toastList(true) : toastList(false)).kids);
  document.title = pageTitle();
  for (const el of root.querySelectorAll("dialog:not([open])")) {
    el.showModal();
    const first = el.querySelector("[data-focus]");
    if (first) first.focus();
  }
  if (active && active !== document.body && active !== document.activeElement) {
    if (active.isConnected && !focusNext && document.activeElement === document.body) active.focus({ preventScroll: true });
    else if (!active.isConnected && !focusNext && document.activeElement === document.body) focusNext = "#main";
  }
  if (focusNext) {
    const el = document.querySelector(focusNext);
    if (el) {
      el.focus({ preventScroll: focusNext === "#main" || focusNext === ".pop" });
      if (focusNext.startsWith("#sec-")) el.scrollIntoView({ block: "center" });
      focusNext = null;
    } else if (app.state || app.screen !== "main") focusNext = null;
  }
  const error = document.querySelector("[data-error]");
  if (error && !hadError) error.scrollIntoView({ block: "nearest" });
  placePop();
  measureStrip();
}

function start(user) {
  app.user = user;
  app.screen = "main";
  app.route = readRoute();
  app.gate = { ...app.gate, code: "", password: "", repeat: "", error: "", note: "" };
  poll();
  loadConfig();
  loadPage();
  render();
}

async function begin() {
  app.screen = "loading";
  render();
  try {
    app.session = await api("GET", "/api/session", undefined, { auth: true });
    if (app.session.user) return start(app.session.user);
    app.screen = app.session.setup ? "setup" : "login";
    focusNext = "[data-focus]";
  } catch (e) {
    app.screen = "error";
    app.error = e.message;
  }
  return render();
}

function listen() {
  window.addEventListener("hashchange", onRoute);
  window.addEventListener("resize", () => {
    placePop();
    measureStrip();
  });
  document.addEventListener("scroll", placePop, { passive: true, capture: true });
  document.addEventListener("visibilitychange", poll);
  darkQuery.addEventListener("change", () => {
    applyTheme();
    render();
  });
  railQuery.addEventListener("change", render);
  document.addEventListener(
    "pointerdown",
    (e) => {
      if (ui.pop && !e.target.closest(".pop") && !ui.pop.anchor.contains(e.target)) closePop(false);
    },
    true,
  );
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && ui.pop) {
      e.preventDefault();
      closePop(true);
    } else if (e.key === "Escape" && ui.drawer) {
      ui.drawer = false;
      focusNext = ".menu-btn";
      render();
    } else if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k" && app.screen === "main" && app.state) {
      e.preventDefault();
      openFinder();
    }
  });
  const hasFiles = (e) => !!e.dataTransfer && [...e.dataTransfer.types].includes("Files");
  const accepts = () => app.screen === "main" && canEdit() && !ui.dialogs.length && !ui.busy;
  const drag = (on) => {
    if (ui.dragging === on) return;
    ui.dragging = on;
    render();
  };
  document.addEventListener("dragover", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = accepts() ? "copy" : "none";
    drag(accepts());
  });
  document.addEventListener("dragleave", (e) => {
    if (!e.relatedTarget) drag(false);
  });
  document.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    drag(false);
    if (accepts()) upload(e.dataTransfer.files);
  });
  window.addEventListener("beforeunload", (e) => {
    if (app.screen === "main" && (settingsDirty() || ui.dialogs.some((d) => ["server", "helper"].includes(d.kind)))) e.preventDefault();
  });
}

document.addEventListener("DOMContentLoaded", () => {
  root = document.getElementById("app");
  app.route = readRoute();
  listen();
  begin();
});
})();
