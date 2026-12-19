'use strict';
{
const $ = id => document.getElementById(id);
const IDLE_MS = 30 * 60 * 1000;      // matches the server's idle limit
const REVEAL_MS = 2 * 60 * 1000;     // an original is hidden again after this
const SHOW_CHARS = 20000;            // very long text is drawn on request
const LABELS = {
  PERSON: 'Name', PATIENT_DATE: 'Date', PHONE_NUMBER: 'Phone', EMAIL_ADDRESS: 'Email', MRN: 'Record no.',
  US_SSN: 'SSN', US_DRIVER_LICENSE: 'Driver license', US_PASSPORT: 'Passport', US_BANK_NUMBER: 'Bank account', MEDICAL_LICENSE: 'Medical license'
};
const ACTIONS = { allowed: 'Allowed', masked: 'Masked', blocked: 'Blocked', would_mask: 'Would mask', would_block: 'Would block', error: 'Failed' };
const AUDIT = {
  signed_in: 'Signed in', signed_out: 'Signed out', sign_in_failed: 'Failed sign-in', log_searched: 'Searched the log',
  record_opened: 'Opened a check', original_revealed: 'Revealed an original', audit_viewed: 'Viewed the audit trail',
  site_user_saved: 'Saved a website account', site_user_disabled: 'Disabled a website account',
  user_token_issued: 'Issued a plugin token', user_disabled: 'Disabled a plugin user',
  setting_changed: 'Changed a setting', retention_purge: 'Deleted expired data'
};
let me = null, logQuery = null, auditQuery = null, lastLog = null, lastAudit = null, opened = 0, revealTimer, idleTimer;

// All data goes in as text nodes, never as HTML.
const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
};
const label = type => LABELS[type] ?? (type[0] + type.slice(1).toLowerCase()).replaceAll('_', ' ');
const withMarks = text => text.split(/(<[A-Z][A-Z_]+>)/).map((part, i) => i % 2 ? el('mark', {}, label(part.slice(1, -1))) : part);
const chip = action => el('span', { className: `chip ${action}` }, ACTIONS[action] ?? action);
const when = iso => {
  const date = new Date(iso), time = date.toLocaleTimeString([], { hour12: false });
  return date.toDateString() === new Date().toDateString() ? time : `${date.toLocaleDateString([], { month: 'short', day: 'numeric' })}, ${time}`;
};
const source = check => ({ UserPromptSubmit: 'Prompt', SlashCommand: 'Command', Attachment: 'Attachment', Media: 'Image or document' })[check.event]
  ?? `${check.tool_name || 'Tool'} ${check.event === 'PreToolUse' ? 'call' : 'result'}`;

async function call(path, body) {
  let response;
  try {
    response = await fetch(`site/${path}`, {
      method: body ? 'POST' : 'GET', headers: { 'X-ProPHIbit': '1', ...(body && { 'Content-Type': 'application/json' }) },
      body: body && JSON.stringify(body)
    });
  } catch { throw new Error("Can't reach the ProPHIbit server."); }
  if (response.status === 401 && path !== 'sign-in') { showSignIn(me ? 'Your session ended. Sign in again.' : ''); throw new Error(''); }
  const data = response.headers.get('Content-Type')?.includes('json') ? await response.json() : null;
  if (!response.ok) throw Object.assign(new Error(data?.error ?? 'That didn\'t work.'), { status: response.status });
  return data;
}

// Signing in and out

function showSignIn(message) {
  me = null;
  clearTimeout(idleTimer);
  clearDetail();
  // Nothing from the log stays in the page after the session ends.
  for (const id of ['log-rows', 'audit-rows', 'log-total']) $(id).replaceChildren();
  $('log-filters').reset(); $('audit-filters').reset();
  $('site').hidden = true; $('sign-in').hidden = false;
  $('sign-in-message').textContent = message;
  $('name').focus();
}

async function start(user) {
  me = user;
  $('sign-in').hidden = true; $('site').hidden = false;
  $('who-name').textContent = me.name;
  $('who-roles').textContent = me.roles.map(r => r[0].toUpperCase() + r.slice(1)).join(', ');
  $('nav-log').hidden = !me.can_read_log; $('nav-audit').hidden = !me.can_read_audit;
  for (const name of ['log', 'audit']) syncDates(name);
  resetIdle();
  if (me.can_read_log) {
    const users = await call('log/users');
    $('user').replaceChildren(el('option', { value: '' }, 'All users'), ...users.map(u => el('option', { value: u }, u)));
  }
  route();
}

$('sign-in-form').addEventListener('submit', async e => {
  e.preventDefault();
  const button = e.submitter ?? e.target.querySelector('button');
  button.disabled = true;
  $('sign-in-message').textContent = '';
  try {
    const user = await call('sign-in', { name: $('name').value.trim(), password: $('password').value });
    e.target.reset();
    await start(user);
  } catch (error) {
    $('sign-in-message').textContent = error.status === 401 ? 'That name and password don\'t match an account.'
      : error.status === 429 ? 'Too many tries. Wait a minute, then try again.' : error.message;
  } finally { button.disabled = false; }
});

async function signOut(message) {
  try { await call('sign-out', {}); } catch (error) { if (me && error.message) message = `${error.message} Your session may still be open.`; }
  showSignIn(message);
}
$('sign-out').addEventListener('click', () => signOut('You\'re signed out.'));

function resetIdle() {
  clearTimeout(idleTimer);
  if (me) idleTimer = setTimeout(() => signOut('You were signed out after 30 minutes without activity.'), IDLE_MS);
}
for (const type of ['click', 'keydown']) addEventListener(type, resetIdle);

function route() {
  if (!me) return;
  const audit = me.can_read_audit && (location.hash === '#audit' || !me.can_read_log);
  clearDetail();
  $('log').hidden = audit; $('audit').hidden = !audit;
  $('nav-log').toggleAttribute('aria-current', !audit); $('nav-audit').toggleAttribute('aria-current', audit);
  if (audit) loadAudit(); else loadLog();
}
addEventListener('hashchange', route);

// Dates are picked in local time and sent as exact moments.

for (const select of document.querySelectorAll('.period'))
  select.append(...[['0', 'Today'], ['1', 'Yesterday'], ['6', 'Last 7 days'], ['29', 'Last 30 days'], ['all', 'All dates'], ['pick', 'Choose dates']]
    .map(([value, text]) => el('option', { value }, text)));
function syncDates(name) {
  for (const node of $(`${name}-filters`).querySelectorAll('.dates')) node.hidden = $(`${name}-period`).value !== 'pick';
}
for (const name of ['log', 'audit']) $(`${name}-period`).addEventListener('change', () => syncDates(name));

function period(name) {
  const choice = $(`${name}-period`).value, today = new Date();
  const day = (date, add = 0) => new Date(date.getFullYear(), date.getMonth(), date.getDate() + add).toISOString();
  if (choice === 'all') return {};
  if (choice === 'pick') {
    const read = id => $(id).value ? new Date(`${$(id).value}T00:00`) : null;
    const from = read(`${name}-from`), to = read(`${name}-to`);
    return { from: from && day(from), to: to && day(to, 1) };
  }
  return choice === '1' ? { from: day(today, -1), to: day(today) } : { from: day(today, -choice) };
}

// Log

async function loadLog(older) {
  const message = $('log-message'), button = $('log-older');
  if (!older) {
    logQuery = { ...period('log'), text: $('text').value, user: $('user').value, action: $('action').value, event: $('event').value };
    lastLog = null;
    clearDetail();
    $('log-rows').replaceChildren();
    $('log-title').textContent = 'Log'; $('log-total').textContent = '';
  }
  button.hidden = true;
  message.textContent = 'Loading…';
  const query = logQuery;
  try {
    const data = await call('log/search', { ...query, ...(lastLog && { before_at: lastLog.at, before_id: lastLog.check_id }) });
    if (query !== logQuery) return; // a newer search replaced this one
    const count = name => data.counts[name] ?? 0;
    const name = { 0: ' today', 1: ' yesterday', 6: ' in 7 days', 29: ' in 30 days' }[$('log-period').value] ?? '';
    $('log-title').textContent = `${count('blocked').toLocaleString()} blocked, ${count('masked').toLocaleString()} masked${name}`;
    const total = Object.values(data.counts).reduce((a, b) => a + b, 0);
    $('log-total').textContent = `${total.toLocaleString()} checks, ${count('allowed').toLocaleString()} allowed`
      + (count('would_mask') + count('would_block') ? `, ${count('would_mask').toLocaleString()} would be masked, ${count('would_block').toLocaleString()} would be blocked` : '')
      + (count('error') ? `, ${count('error').toLocaleString()} failed` : '');
    $('log-rows').append(...data.rows.map(logRow));
    lastLog = data.rows.at(-1) ?? lastLog;
    button.hidden = !data.has_more;
    message.textContent = $('log-rows').children.length ? '' : 'No checks match. Try other dates or fewer filters.';
  } catch (error) { if (query === logQuery) message.textContent = error.message; }
}

function logRow(check) {
  const row = el('tr', {},
    el('td', {}, el('button', { type: 'button' }, when(check.at))), el('td', {}, check.user_name), el('td', {}, source(check)),
    el('td', {}, chip(check.action)),
    el('td', { className: 'wide' }, ...(check.preview === null ? [el('span', { className: 'quiet' }, 'Text not stored')] : withMarks(check.preview))),
    el('td', { className: 'number' }, String(check.found)));
  row.addEventListener('click', () => openCheck(check.check_id, row));
  return row;
}

function clearDetail() {
  opened++;
  clearTimeout(revealTimer);
  $('detail').replaceChildren(el('p', { className: 'quiet' }, 'Select a check to see its details.'));
  for (const row of $('log-rows').children) row.removeAttribute('aria-selected');
}

async function openCheck(id, row) {
  clearDetail();
  const ticket = opened;
  row.setAttribute('aria-selected', 'true');
  let check;
  try { check = await call(`log/checks/${id}`); }
  catch (error) { if (ticket === opened) $('detail').replaceChildren(el('p', {}, error.message)); return; }
  if (ticket !== opened) return;

  const fact = (name, value) => el('div', {}, el('dt', {}, name), el('dd', {}, value));
  const score = f => f.min_score === f.max_score ? f.max_score.toFixed(2) : `${f.min_score.toFixed(2)} to ${f.max_score.toFixed(2)}`;
  const facts = el('dl', {}, fact('User', check.user_name), fact('Time', new Date(check.at).toLocaleString()),
    ...check.findings.map(f => fact(label(f.type), `${f.count} found, score ${score(f)}`)),
    ...(check.machine ? [fact('Computer', check.machine)] : []), fact('Rules version', check.policy_version), fact('Check time', `${check.duration_ms} ms`),
    ...(check.original_expires_at ? [fact('Original deleted on', new Date(check.original_expires_at).toLocaleDateString())] : []));
  $('detail').replaceChildren(
    el('div', { className: 'detail-title' }, el('h2', {}, source(check)), chip(check.action)),
    ...(check.log_only && check.action.startsWith('would') ? [el('p', { className: 'logged-only' }, 'Log only: nothing was masked or blocked. Claude got the original.')] : []),
    check.masked_content === null ? el('p', { className: 'quiet' }, check.action === 'error' ? (check.log_only ? 'This check failed. In log-only mode Claude still got the original.' : 'This check failed, so nothing was sent to Claude.') : 'The text of this check wasn\'t stored.')
      : textBox(check.masked_content, withMarks),
    facts,
    ...(me.can_reveal && check.original_expires_at ? [revealForm(check)] : []));
  if (matchMedia('(max-width: 1100px)').matches) $('detail').scrollIntoView();
}

function textBox(text, draw, className = 'content') {
  const box = el('div', { className, tabIndex: 0 }, ...draw(text.slice(0, SHOW_CHARS)));
  if (text.length > SHOW_CHARS) {
    const more = el('button', { type: 'button' }, `Show all ${text.length.toLocaleString()} characters`);
    more.addEventListener('click', () => box.replaceChildren(...draw(text)));
    box.append(el('br'), more);
  }
  return box;
}

function revealForm(check) {
  const reason = el('textarea', { id: 'reason', rows: 3, required: true, minLength: 10, maxLength: 500 });
  const button = el('button', { className: 'primary' }, 'Reveal original');
  const message = el('p', { className: 'message', role: 'alert' });
  const form = el('form', { id: 'reveal' }, el('label', { htmlFor: 'reason' }, 'Reason for viewing the original'), reason, button, message,
    el('p', { className: 'quiet' }, 'Your name, the time and this reason go in the audit trail before anything is shown. Don\'t put patient details in the reason.'));
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const ticket = opened;
    button.disabled = true; message.textContent = '';
    try {
      const { content } = await call(`log/checks/${check.check_id}/reveal`, { reason: reason.value });
      if (ticket !== opened) return;
      const hide = el('button', { type: 'button' }, 'Hide original');
      const shown = el('div', { id: 'reveal' }, el('label', {}, 'Original'), textBox(content, text => [text], 'content original'), hide,
        el('p', { className: 'quiet' }, 'Hidden again after 2 minutes.'));
      const conceal = () => { clearTimeout(revealTimer); reason.value = ''; shown.replaceWith(form); };
      hide.addEventListener('click', conceal);
      form.replaceWith(shown);
      revealTimer = setTimeout(conceal, REVEAL_MS);
    } catch (error) { message.textContent = error.message; } finally { button.disabled = false; }
  });
  return form;
}

$('log-filters').addEventListener('submit', e => { e.preventDefault(); loadLog(); });
for (const id of ['user', 'action', 'event']) $(id).addEventListener('change', () => loadLog());
$('log-period').addEventListener('change', () => { if ($('log-period').value !== 'pick') loadLog(); });
$('log-older').addEventListener('click', () => loadLog(true));

// Audit trail

async function loadAudit(older) {
  const message = $('audit-message'), button = $('audit-older');
  if (!older) { auditQuery = period('audit'); lastAudit = null; $('audit-rows').replaceChildren(); }
  button.hidden = true;
  message.textContent = 'Loading…';
  const query = auditQuery;
  try {
    const data = await call('audit', { ...query, ...(lastAudit && { before_id: lastAudit.id }) });
    if (query !== auditQuery) return;
    $('audit-rows').append(...data.rows.map(entry => el('tr', {}, el('td', {}, when(entry.at)), el('td', {}, entry.actor),
      el('td', {}, AUDIT[entry.action] ?? entry.action), el('td', { className: 'wide' }, ...withMarks(entry.detail)))));
    lastAudit = data.rows.at(-1) ?? lastAudit;
    button.hidden = !data.has_more;
    message.textContent = $('audit-rows').children.length ? '' : 'Nothing recorded in this period.';
  } catch (error) { if (query === auditQuery) message.textContent = error.message; }
}
$('audit-filters').addEventListener('submit', e => { e.preventDefault(); loadAudit(); });
$('audit-period').addEventListener('change', () => { if ($('audit-period').value !== 'pick') loadAudit(); });
$('audit-older').addEventListener('click', () => loadAudit(true));

call('me').then(start, error => { if (error.message) showSignIn(error.message); });
}
