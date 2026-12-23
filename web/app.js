'use strict';
// Everything that comes from the sensor is shown with textContent: names of files and programs come from whoever attacks.

const T = {
  en: {
    other: '中文', login: 'Open the console', loginHelp: 'The console prints its address with the key when it starts: docker compose logs console', key: 'Key', open: 'Open',
    holds: 'Waiting for your decision', alerts: 'Alerts', allowed: 'Called false alarms', log: 'What was done',
    allowedHelp: 'These alerts are not reported any more. Remove an entry to get them back.',
    modeProgram: (l) => `An alert that is ${l} or more serious pauses the program that the service started, until you decide. The service itself goes on.`,
    modeContainer: (l) => `An alert that is ${l} or more serious pauses the whole container, until you decide.`,
    modeOff: 'Nothing is paused without asking. You can pause a program or its container from an alert below.',
    noHolds: 'Nothing is paused.', noAlerts: 'No alerts.', noAllowed: 'None.', noLog: 'Nothing yet.',
    watching: (s) => `${s.host}, ${s.events.toLocaleString('en')} events, ${s.lost.toLocaleString('en')} lost`, offline: 'no connection to the sensor',
    release: 'Release', releaseAllow: 'False alarm: release and do not report again', pausedNow: 'Paused. Decide at the top of the page.', allowedNow: 'Noted. You can take it back below.', kill: 'End it', sure: 'Really end it?', similar: 'also similar ones', similarHelp: 'Also with other arguments, and for files also others of the same kind in the same folder',
    allow: 'False alarm: do not report again', pause: 'Pause the program', pauseContainer: 'Pause the container', forget: 'Remove',
    since: 'paused', container: 'Container', host: 'Host', chain: 'Started by', command: 'Command', parent: 'Command of the parent', file: 'File', script: 'Script', from: 'From', to: 'To', address: 'Address', user: 'User', folder: 'Folder', processes: 'Processes',
    scope: { program: 'program', container: 'whole container' }, byUser: 'paused by you', all: 'all', times: 'times',
    done: { paused: 'paused', released: 'released', killed: 'ended by you', ended: 'has ended by itself', resumed: 'was resumed by somebody else and paused again', skipped: 'was not paused', failed: 'could not be paused', allowed: 'called a false alarm', forgotten: 'exception removed' },
    notifyOn: 'Notify me here', notifyActive: 'Notifications on', notifyDenied: 'Notifications blocked by the browser', wrongKey: 'This key is not valid any more. Take the new address from the log of the console.',
    update: (v) => `mini-edr ${v.latest} is available; this is ${v.version}. `, changes: 'What is new', updateHow: '. To install it, run this in the folder of mini-edr: ',
    rule: 'Description of the Sigma rule', messages: {},
  },
  zh: {
    other: 'English', login: '開啟主控台', loginHelp: '主控台啟動時會顯示含有金鑰的網址：docker compose logs console', key: '金鑰', open: '開啟',
    holds: '等你決定', alerts: '告警', allowed: '已標為誤報', log: '處置紀錄',
    allowedHelp: '這些告警不再回報。移除後會恢復告警。',
    modeProgram: (l) => `出現 ${l} 以上的告警時，先暫停服務啟動的可疑程式，等你決定。服務本身繼續運作。`,
    modeContainer: (l) => `出現 ${l} 以上的告警時，先暫停整個容器，等你決定。`,
    modeOff: '目前不會自動暫停任何程式。你可以從下方的告警暫停程式或整個容器。',
    noHolds: '目前沒有暫停中的程式。', noAlerts: '沒有告警。', noAllowed: '沒有。', noLog: '還沒有紀錄。',
    watching: (s) => `${s.host}，${s.events.toLocaleString('en')} 個事件，漏失 ${s.lost.toLocaleString('en')}`, offline: '感測器沒有回應',
    release: '放行', releaseAllow: '是誤報：放行，以後不再告警', pausedNow: '已暫停，請在本頁最上方決定。', allowedNow: '已記住，可在下方移除。', kill: '終止', sure: '確定終止？', similar: '類似的也算', similarHelp: '參數不同也算；檔案則包含同一資料夾中的同類檔案',
    allow: '是誤報：以後不再告警', pause: '暫停這個程式', pauseContainer: '暫停整個容器', forget: '移除',
    since: '暫停於', container: '容器', host: '主機', chain: '啟動過程', command: '命令', parent: '上一層的命令', file: '檔案', script: '腳本', from: '原位置', to: '新位置', address: '位址', user: '使用者', folder: '資料夾', processes: '程序',
    scope: { program: '程式', container: '整個容器' }, byUser: '由你暫停', all: '全部', times: '次',
    done: { paused: '已暫停', released: '已放行', killed: '已由你終止', ended: '已自行結束', resumed: '被其他程式恢復執行，已再次暫停', skipped: '沒有暫停', failed: '無法暫停', allowed: '已標為誤報', forgotten: '已移除例外' },
    notifyOn: '開啟桌面通知', notifyActive: '桌面通知已開啟', notifyDenied: '瀏覽器封鎖了通知', wrongKey: '金鑰已失效，請從主控台的紀錄取得新的網址。',
    update: (v) => `mini-edr 有新版 ${v.latest}，目前是 ${v.version}。`, changes: '查看變更', updateHow: '。要安裝時，在 mini-edr 資料夾執行：',
    rule: 'Sigma 規則說明', messages: {
      'the alert is about the service itself; only its whole container can be paused': '告警對象是服務本身，只能暫停整個容器', 'the process has ended': '程式已經結束',
      'the sensor does not answer': '感測器沒有回應', 'the command line is too long to recognise it again; allow similar ones': '命令列太長，無法辨識是否相同；請勾選「類似的也算」',
      'only programs in containers are paused': '只能暫停容器中的程式' },
  },
};

const $ = (id) => document.getElementById(id);
const store = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private window */ } } };

let lang = store.get('lang') || (navigator.language.startsWith('zh') ? 'zh' : 'en');
let t = T[lang];
let key = store.get('key');
let status = null, rules = {}, connected = false, version = null;
let groups = new Map(), byID = new Map(), past = [], filter = 'high', head = null;
const MAX = 1000;

// el makes an element. Strings become text, never HTML.
function el(name, props, ...children) {
  const e = document.createElement(name);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== false) e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
  return e;
}

// visible shows control characters and those that change the direction of text.
const visible = (s) => String(s).replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
const quote = (args) => (args || []).map((a) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replaceAll("'", `'\\''`)}'`)).join(' ');
const time = (s) => new Date(s).toLocaleString(lang === 'zh' ? 'zh-TW' : 'en-GB', { hour12: false });
const message = (m) => t.messages[m] || m;

// --- connection -------------------------------------------------------------------------

async function call(path, options = {}) {
  const r = await fetch(path, { ...options, headers: { Authorization: 'Bearer ' + key, ...options.headers } });
  if (r.status === 401) { login(true); throw new Error(t.wrongKey); }
  return r;
}

async function ask(request) {
  const r = await call('/api/do', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(request) });
  const a = await r.json();
  if (!a.ok) throw new Error(message(a.error));
  return a;
}

async function act(request, button) {
  const box = button.parentElement;
  box.querySelector('.result')?.remove();
  button.disabled = true;
  let text = '', wrong = false;
  try { await ask(request); text = { pause: t.pausedNow, allow: t.allowedNow }[request.do]; } catch (e) { text = e.message; wrong = true; }
  button.disabled = false;
  if (text) box.append(el('span', { class: 'result' + (wrong ? ' wrong' : ''), role: 'status' }, text));
  if (!wrong) await refresh();
}

let waiting = null;
function refresh() {
  if (!waiting) {
    waiting = (async () => {
      try { status = (await ask({ do: 'status' })).status; connected = true; } catch { connected = false; }
      waiting = null;
      showStatus();
    })();
  }
  return waiting;
}

let planned = false;
function soon() {
  if (planned) return;
  planned = true;
  setTimeout(() => { planned = false; refresh(); showAlerts(); showLog(); }, 250);
}

async function watch() {
  for (;;) {
    try {
      const r = await call('/api/watch');
      if (!r.ok) throw new Error();
      askVersion(); // it may be another one than before
      groups = new Map(); byID = new Map(); past = []; head = null;
      let rest = '';
      const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        const lines = (rest + value).split('\n');
        rest = lines.pop();
        for (const l of lines) line(JSON.parse(l));
        soon();
      }
    } catch { /* tried again below */ }
    if (!key) return;
    connected = false;
    showStatus();
    await new Promise((f) => setTimeout(f, 3000));
  }
}

const opened = new Date().toISOString();
let number = 0;
function line(r) {
  if (r.type === 'watch') { head = r; number = r.next - 1; return; }
  number++;
  const seen = JSON.parse(store.get('seen') || '{}');
  const fresh = seen.run === head.run ? number > seen.number : r.time > opened;
  if (r.type === 'alert') {
    const id = [r.rule, r.container, r.chain, r.severity].join('\n');
    const g = groups.get(id) || { count: 0 };
    groups.delete(id); // the newest group comes last
    groups.set(id, { ...g, id, count: g.count + 1, last: r });
    byID.set(r.alert_id, r);
    if (groups.size > MAX) groups.delete(groups.keys().next().value);
    if (byID.size > 5000) byID.delete(byID.keys().next().value);
    if (fresh && (r.severity === 'high' || r.severity === 'critical')) popup(r.rule + ' ' + r.severity, r.reason, id);
  } else if (r.type === 'response') {
    past.push(r);
    if (past.length > 200) past.shift();
    if (fresh && r.action === 'paused' && r.by !== 'user') popup(t.holds, message(r.message), 'hold' + r.hold);
  }
  if (fresh) store.set('seen', JSON.stringify({ run: head.run, number }));
}

// --- notifications of the browser ---------------------------------------------------------

function popup(title, body, tag) {
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  const n = new Notification('mini-edr: ' + title, { body: visible(body).slice(0, 300), tag });
  n.onclick = () => { window.focus(); n.close(); };
}

function showNotify() {
  const p = 'Notification' in window ? Notification.permission : 'denied';
  $('notify').textContent = p === 'granted' ? t.notifyActive : p === 'denied' ? t.notifyDenied : t.notifyOn;
  $('notify').disabled = p !== 'default';
}

// --- the page ---------------------------------------------------------------------------

const facts = (list) => el('dl', { class: 'facts' }, ...list.filter(([, v]) => v).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, visible(v))]));
const badge = (s) => el('span', { class: 'badge ' + s }, s);
const titleOf = (rule) => { const m = /^\*\*(.+?)\*\*/.exec(rules[rule] || ''); return m && m[1].replace(/`/g, '').replace(/\s*[（(](high|medium|low)[^）)]*[）)]/g, '').replace(/[。.]$/, ''); };

function similarBox() {
  const box = el('input', { type: 'checkbox' });
  return [box, el('label', { title: t.similarHelp }, box, t.similar)];
}

function killButton(id) {
  const b = el('button', { type: 'button', class: 'danger' }, t.kill);
  b.addEventListener('click', () => {
    if (b.classList.contains('sure')) return act({ do: 'kill', hold: id }, b);
    b.classList.add('sure'); b.textContent = t.sure;
    setTimeout(() => { b.classList.remove('sure'); b.textContent = t.kill; }, 6000);
  });
  return b;
}

function holdCard(h) {
  const alert = (h.kinds || [])[0];
  const rule = alert ? alert.rule : '';
  const [box, label] = similarBox();
  const canAllow = !!alert;
  return el('article', { class: 'card' },
    el('div', { class: 'head' }, h.severity && badge(h.severity), el('h3', {}, titleOf(rule) || visible(h.reason) || t.scope[h.scope]), el('span', { class: 'when' }, `#${h.hold}, ${t.scope[h.scope]}, ${h.by === 'user' ? t.byUser : h.by}, ${t.since} ${time(h.since)}`)),
    h.reason && el('p', { class: 'reason' }, visible(h.reason)),
    facts([[t.chain, h.chain], [t.command, quote(h.args)], [t.container, h.container], [t.address, alert && alert.dest], [t.file, alert && alert.path], [t.processes, h.processes.map((p) => `${p.name} (${p.pid})`).join(', ')]]),
    advice(rule),
    el('div', { class: 'actions' },
      el('button', { type: 'button', class: 'strong', onclick: (e) => act({ do: 'release', hold: h.hold }, e.target) }, t.release),
      canAllow && el('button', { type: 'button', onclick: (e) => act({ do: 'release', hold: h.hold, allow: true, similar: box.checked }, e.target) }, t.releaseAllow),
      canAllow && label,
      killButton(h.hold)));
}

let shownHolds = '';
function showStatus() {
  $('state').className = connected ? '' : 'off';
  $('state').textContent = connected && status ? t.watching(status) : t.offline;
  if (!status) return;
  $('mode').textContent = { program: t.modeProgram, container: t.modeContainer }[status.mode]?.(status.level) || t.modeOff;
  $('n-holds').textContent = status.holds.length || '';
  $('n-allowed').textContent = status.allowed.length || '';
  document.title = (status.holds.length ? `(${status.holds.length}) ` : '') + 'mini-edr';
  const now = JSON.stringify([status.holds, status.allowed, lang, Object.keys(rules).length]);
  if (now === shownHolds) return; // do not replace a button that somebody is about to press
  shownHolds = now;
  $('holds').replaceChildren(...(status.holds.length ? status.holds.map(holdCard) : [el('p', { class: 'empty' }, t.noHolds)]));
  $('allowed').replaceChildren(status.allowed.length ? el('div', { class: 'list' }, ...status.allowed.map((a) => el('div', { class: 'row' },
    el('span', { class: 'rule', title: a.rule }, a.rule),
    el('span', { class: 'what' }, titleOf(a.rule) || '', el('span', { class: 'chain' }, visible([a.chain, a.similar ? '…' : a.command, a.path, a.dest, a.why].filter(Boolean).join('｜')))),
    el('button', { type: 'button', onclick: (e) => act({ do: 'forget', exception: a.exception }, e.target) }, t.forget)))) : el('p', { class: 'empty' }, t.noAllowed));
}

function alertBody(a) {
  const [box, label] = similarBox();
  return el('div', { class: 'body' },
    el('p', { class: 'reason' }, visible(a.reason)),
    facts([[t.chain, a.chain], [t.command, quote(a.args)], [t.script, a.script], [t.parent, quote(a.parent_args)], [t.folder, a.cwd], [t.from, a.from], [a.from ? t.to : t.file, a.path], [t.address, a.dest], [t.container, a.container], [t.host, a.host], [t.user, a.uid === undefined ? '' : `uid ${a.uid}`], ['ATT&CK', (a.attack || []).join(', ')]]),
    advice(a.rule),
    a.rule_url && /^https:/.test(a.rule_url) && el('p', {}, el('a', { href: a.rule_url, target: '_blank', rel: 'noreferrer' }, t.rule)),
    el('div', { class: 'actions' },
      el('button', { type: 'button', onclick: (e) => act({ do: 'allow', alert: a.alert_id, similar: box.checked }, e.target) }, t.allow), label,
      a.container && el('button', { type: 'button', onclick: (e) => act({ do: 'pause', alert: a.alert_id }, e.target) }, t.pause),
      a.container && el('button', { type: 'button', onclick: (e) => act({ do: 'pause', alert: a.alert_id, scope: 'container' }, e.target) }, t.pauseContainer)));
}

const rows = new Map();
function showAlerts() {
  const all = [...groups.values()].reverse();
  const level = (g) => (g.last.severity === 'critical' ? 'high' : g.last.severity === 'informational' ? 'low' : g.last.severity);
  const count = (f) => all.filter((g) => f === 'all' || level(g) === f).length;
  $('filter').replaceChildren(...['high', 'medium', 'low', 'all'].map((f) => el('button', { type: 'button', 'aria-pressed': String(f === filter), onclick: () => { filter = f; showAlerts(); } }, `${f === 'all' ? t.all : f} ${count(f)}`)));
  const shown = all.filter((g) => filter === 'all' || level(g) === filter).slice(0, 200);
  const list = el('div', { class: 'list' });
  for (const id of rows.keys()) if (!groups.has(id)) rows.delete(id);
  for (const g of shown) {
    let row = rows.get(g.id);
    if (!row || row.lang !== lang || row.rules !== Object.keys(rules).length) {
      const d = el('details', {}, el('summary', {}));
      d.addEventListener('toggle', () => { while (d.children.length > 1) d.lastChild.remove(); if (d.open) d.append(alertBody(groups.get(g.id).last)); });
      row = { d, lang, rules: Object.keys(rules).length };
      rows.set(g.id, row);
    }
    if (row.count !== g.count) {
      row.count = g.count;
      const a = g.last;
      row.d.firstChild.replaceChildren(badge(a.severity), el('span', { class: 'rule', title: a.rule }, a.rule.replace(/^sigma:(.{4}).*/, 'sigma:$1')),
        el('span', { class: 'what' }, titleOf(a.rule) || visible(a.reason), el('span', { class: 'chain' }, visible(a.chain))),
        el('span', { class: 'when' }, (g.count > 1 ? `${g.count} ${t.times}, ` : '') + time(a.time)));
    }
    list.append(row.d);
  }
  const open = document.activeElement;
  $('alerts').replaceChildren(shown.length ? list : el('p', { class: 'empty' }, t.noAlerts));
  if (open && open.isConnected) open.focus({ preventScroll: true });
}

function showLog() {
  $('log').replaceChildren(...(past.length ? [...past].reverse().slice(0, 50).map((r) => {
    const a = byID.get(r.alert_id);
    const what = r.hold ? `#${r.hold} ` : '';
    return el('li', {}, el('span', { class: 'when' }, time(r.time)), el('span', {}, `${what}${t.done[r.action] || r.action}`, r.message || a ? `: ${visible(message(r.message || ''))}${a && r.action !== 'paused' ? ` (${a.rule}, ${visible(a.chain)})` : ''}` : ''));
  }) : [el('li', { class: 'when' }, t.noLog)]));
}

// advice shows the description of a rule. It is a small part of Markdown, from the documents of mini-edr.
function advice(rule) {
  if (!rules[rule]) return null;
  const box = el('div', { class: 'advice' });
  for (const part of rules[rule].split(/\n{2,}/)) {
    if (part.startsWith('|')) {
      const lines = part.split('\n').filter((l) => !/^\|[-|: ]+\|$/.test(l));
      box.append(el('div', { class: 'wide' }, el('table', {}, ...lines.map((l) => el('tr', {}, ...l.slice(1, -1).split(/(?<!\\)\|/).map((c) => el('td', {}, ...inline(c.trim()))))))));
    } else box.append(el('p', {}, ...inline(part)));
  }
  return box;
}
function inline(s) {
  return s.split(/(\*\*.+?\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/).filter(Boolean).map((x) =>
    x.startsWith('**') ? el('strong', {}, ...inline(x.slice(2, -2))) : x.startsWith('`') ? el('code', {}, x.slice(1, -1)) : x.startsWith('[') ? x.slice(1, x.indexOf(']')) : x.replaceAll('\\|', '|'));
}

// --- new versions -----------------------------------------------------------------------

async function askVersion() {
  if (key) try { version = await (await call('/api/version')).json(); } catch { /* asked again in an hour */ }
  showVersion();
}
function showVersion() {
  $('update').hidden = !(key && version && version.latest);
  if (version && version.latest) $('update').replaceChildren(t.update(version), el('a', { href: version.page, target: '_blank', rel: 'noopener noreferrer' }, t.changes), t.updateHow, el('code', {}, './update.sh'));
}
setInterval(askVersion, 3600e3);

// --- start ------------------------------------------------------------------------------

async function language() {
  t = T[lang];
  document.documentElement.lang = lang === 'zh' ? 'zh-Hant' : 'en';
  for (const e of document.querySelectorAll('[data-t]')) e.textContent = t[e.dataset.t];
  $('lang').textContent = t.other;
  showNotify();
  if (key) try { rules = await (await call('/api/rules/' + lang)).json(); } catch { rules = {}; }
  showStatus(); showAlerts(); showLog(); showVersion();
}

function login(wrong) {
  key = null;
  store.set('key', '');
  $('page').hidden = true; $('login').hidden = false; $('update').hidden = true;
  $('state').textContent = wrong ? t.wrongKey : '';
}

function start() {
  $('login').hidden = !!key; $('page').hidden = !key;
  language();
  if (key) { refresh(); watch(); askVersion(); }
}

$('lang').addEventListener('click', () => { lang = lang === 'zh' ? 'en' : 'zh'; store.set('lang', lang); language(); });
$('notify').addEventListener('click', async () => { await Notification.requestPermission(); showNotify(); });
$('login').addEventListener('submit', (e) => { e.preventDefault(); key = $('key').value.trim().replace(/^.*#key=/, ''); if (key) { store.set('key', key); $('key').value = ''; start(); } });
function fromHash() {
  const m = /^#key=([\w-]+)$/.exec(location.hash);
  if (!m) return false;
  key = m[1];
  store.set('key', key);
  window.history.replaceState(null, '', location.pathname); // not in the history of the browser
  return true;
}
window.addEventListener('hashchange', () => { if (fromHash()) location.reload(); });
fromHash();
start();
setInterval(() => { if (key && !document.hidden) refresh(); }, 5000);
