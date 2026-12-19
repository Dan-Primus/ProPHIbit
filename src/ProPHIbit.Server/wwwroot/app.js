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
const ACTIONS = { allowed: 'Allowed', masked: 'Masked', blocked: 'Blocked', would_mask: 'Would mask', would_block: 'Would block', overridden: 'Overridden', error: 'Failed' };
const AUDIT = {
  signed_in: 'Signed in', signed_out: 'Signed out', sign_in_failed: 'Failed sign-in', log_searched: 'Searched the log',
  record_opened: 'Opened a check', original_revealed: 'Revealed an original', audit_viewed: 'Viewed the audit trail',
  site_user_saved: 'Saved a website account', site_user_disabled: 'Disabled a website account',
  user_token_issued: 'Issued a plugin token', user_disabled: 'Disabled a plugin user',
  dashboard_viewed: 'Viewed the dashboard', rules_published: 'Published rules', example_added: 'Added a test example', example_removed: 'Removed a test example', check_overridden: 'Overrode a check', setting_changed: 'Changed a setting', retention_purge: 'Deleted expired data'
};
let me = null, logQuery = null, auditQuery = null, lastLog = null, lastAudit = null, opened = 0, selected = null, openNext = null, dashTicket = 0, revealTimer, idleTimer;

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
  if (!response.ok) throw Object.assign(new Error(data?.error ?? 'That didn\'t work.'), { status: response.status, problems: data?.problems });
  return data;
}

const rules = rulesPage({ $, el, label, withMarks, call, when });
const users = usersPage({ $, el, call });
const about = aboutPages({ $, el, call });

// Signing in and out

function showSignIn(message) {
  me = null;
  clearTimeout(idleTimer);
  clearDetail();
  // Nothing from the log stays in the page after the session ends.
  dashTicket++; openNext = null; rules.clear(); users.clear();
  for (const id of ['log-rows', 'audit-rows', 'log-total', 'log-updated', 'dash-summary', 'dash-bars', 'dash-table', 'dash-facts', 'dash-types', 'dash-sources', 'dash-close', 'user', 'machine', 'dash-user']) $(id).replaceChildren();
  $('log-filters').reset(); $('audit-filters').reset(); $('dash-filters').reset();
  $('dash-title').textContent = 'Dashboard'; $('log-title').textContent = 'Log'; $('dash-mode').hidden = true; hideTip();
  $('site').hidden = true; $('sign-in').hidden = false;
  $('sign-in-message').textContent = message;
  $('name').focus();
}

async function start(user) {
  me = user;
  $('sign-in').hidden = true; $('site').hidden = false;
  $('who-name').textContent = me.name;
  $('who-roles').textContent = me.roles.map(r => (r[0].toUpperCase() + r.slice(1)).replace('-', ' ')).join(', ');
  $('nav-log').hidden = $('nav-dashboard').hidden = !me.can_read_log; $('dash-user-box').hidden = !me.can_reveal; $('nav-audit').hidden = !me.can_read_audit; $('nav-users').hidden = !me.can_manage_users; $('nav-rules').hidden = !me.can_edit_rules;
  for (const name of ['log', 'audit']) syncDates(name);
  resetIdle();
  if (me.can_read_log) {
    const [people, machines] = await Promise.all([call('log/users'), call('log/machines')]);
    for (const id of ['user', 'dash-user']) $(id).replaceChildren(el('option', { value: '' }, 'All users'), ...people.map(u => el('option', { value: u }, u)));
    $('machine').replaceChildren(el('option', { value: '' }, 'All computers'), ...machines.map(m => el('option', { value: m }, m)));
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
  const pages = { ...(me.can_read_log && { dashboard: loadDashboard, log: loadLog }), ...(me.can_edit_rules && { rules: rules.load }), ...(me.can_manage_users && { users: () => users.load(me.name) }), ...(me.can_read_audit && { audit: loadAudit }),
    'release-notes': about.loadNotes, about: about.loadAbout };
  const page = location.hash.slice(1) in pages ? location.hash.slice(1) : Object.keys(pages)[0];
  clearDetail(); hideTip();
  for (const name of ['dashboard', 'log', 'rules', 'users', 'audit', 'release-notes', 'about']) {
    $(name).hidden = name !== page;
    if (name === page) $(`nav-${name}`).setAttribute('aria-current', 'page'); else $(`nav-${name}`).removeAttribute('aria-current');
  }
  pages[page]?.();
  if (page === 'log' && openNext) openCheck(openNext);
  openNext = null;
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

// A refresh keeps the rows and the open check on screen until the new rows arrive.
async function loadLog({ older = false, refresh = false } = {}) {
  const message = $('log-message'), button = $('log-older');
  if (!older) {
    logQuery = { ...period('log'), text: $('text').value, user: $('user').value, machine: $('machine').value, action: $('action').value, event: $('event').value };
    if (!refresh) {
      lastLog = null;
      clearDetail();
      $('log-rows').replaceChildren();
      $('log-title').textContent = 'Log'; $('log-total').textContent = $('log-updated').textContent = '';
    }
  }
  button.hidden = true;
  $('log-refresh').disabled = refresh;
  if (!refresh) message.textContent = 'Loading…';
  const query = logQuery;
  try {
    const data = await call('log/search', { ...query, ...(older && lastLog && { before_at: lastLog.at, before_id: lastLog.check_id }) });
    if (query !== logQuery) return; // a newer search replaced this one
    const count = name => data.counts[name] ?? 0;
    const name = { 0: ' today', 1: ' yesterday', 6: ' in 7 days', 29: ' in 30 days' }[$('log-period').value] ?? '';
    $('log-title').textContent = `${count('blocked').toLocaleString()} blocked, ${count('masked').toLocaleString()} masked${name}`;
    const total = Object.values(data.counts).reduce((a, b) => a + b, 0);
    $('log-total').textContent = `${total.toLocaleString()} checks, ${count('allowed').toLocaleString()} allowed`
      + (count('would_mask') + count('would_block') ? `, ${count('would_mask').toLocaleString()} would be masked, ${count('would_block').toLocaleString()} would be blocked` : '')
      + (count('error') ? `, ${count('error').toLocaleString()} failed` : '');
    if (older) $('log-rows').append(...data.rows.map(logRow)); else $('log-rows').replaceChildren(...data.rows.map(logRow));
    lastLog = data.rows.at(-1) ?? (older ? lastLog : null);
    $('log-updated').textContent = `(updated ${new Date().toLocaleTimeString([], { hour12: false })})`;
    button.hidden = !data.has_more;
    message.textContent = $('log-rows').children.length ? '' : 'No checks match. Try other dates or fewer filters.';
  } catch (error) { if (query === logQuery) message.textContent = error.message; } finally { if (query === logQuery) $('log-refresh').disabled = false; }
}

function logRow(check) {
  const row = el('tr', {},
    el('td', {}, el('button', { type: 'button' }, when(check.at))), el('td', {}, check.user_name), el('td', {}, check.machine ?? ''), el('td', {}, source(check)),
    el('td', {}, chip(check.action)),
    el('td', { className: 'wide' }, ...(check.preview === null ? [el('span', { className: 'quiet' }, 'Text not stored')] : withMarks(check.preview))),
    el('td', { className: 'number' }, String(check.found)));
  if (check.check_id === selected) row.setAttribute('aria-selected', 'true');
  row.dataset.id = check.check_id;
  row.addEventListener('click', () => openCheck(check.check_id));
  return row;
}

function clearDetail() {
  opened++;
  selected = null;
  clearTimeout(revealTimer);
  $('detail').replaceChildren(el('p', { className: 'quiet' }, 'Select a check to see its details.'));
  for (const row of $('log-rows').children) row.removeAttribute('aria-selected');
}

async function openCheck(id) {
  clearDetail();
  const ticket = opened;
  selected = id;
  for (const row of $('log-rows').children) if (row.dataset.id === id) row.setAttribute('aria-selected', 'true');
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
    ...(check.action === 'overridden' ? [el('p', { className: 'logged-only' }, check.event === 'PreToolUse' ? 'Overridden: this was blocked, and the person chose to allow it.' : 'Overridden: the person chose to send the original, so Claude got it.')] : []),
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
for (const id of ['user', 'machine', 'action', 'event']) $(id).addEventListener('change', () => loadLog());
$('log-period').addEventListener('change', () => { if ($('log-period').value !== 'pick') loadLog(); });
$('log-older').addEventListener('click', () => loadLog({ older: true }));
$('log-refresh').addEventListener('click', () => loadLog({ refresh: true }));

// Dashboard

const SOURCES = { UserPromptSubmit: 'Prompts', SlashCommand: 'Commands', Attachment: 'Attachments', Media: 'Images and documents' };
const number = n => Math.round(n).toLocaleString();
let bars = [], tipAt = -1;

// Bars start at local midnight (or on the hour for Today), so days are right across clock changes.
function edges() {
  const days = Number($('dash-period').value), now = new Date(), list = [];
  for (let i = 0; i <= (days === 1 ? 24 : days); i++)
    list.push(days === 1 ? new Date(now.getFullYear(), now.getMonth(), now.getDate(), i) : new Date(now.getFullYear(), now.getMonth(), now.getDate() - days + 1 + i));
  return list.filter((d, i) => !i || d > list[i - 1]); // an hour is skipped when clocks go forward
}

async function loadDashboard() {
  const ticket = ++dashTicket, at = edges(), hourly = $('dash-period').value === '1', parts = document.querySelectorAll('.dash-data');
  $('dash-refresh').disabled = true;
  for (const part of parts) part.classList.add('loading');
  try {
    const { data, cutoffs, log_only, detecting } = await call('dashboard', { edges: at, user: $('dash-user').value });
    if (ticket !== dashTicket) return;
    hideTip();
    $('dash-mode').hidden = !log_only;
    bars = at.slice(0, -1).map(from => ({
      from, total: 0, n: {},
      name: hourly ? from.toLocaleTimeString([], { hour: 'numeric' }) : from.toLocaleDateString([], at.length <= 8 ? { weekday: 'short', day: 'numeric' } : { month: 'short', day: 'numeric' })
    }));
    for (const { bar, action, count } of data.bars) { bars[bar].n[action] = count; bars[bar].total += count; }
    for (const bar of bars) {
      const n = name => bar.n[name] ?? 0;
      Object.assign(bar, { masked: n('masked'), passed: n('would_mask'), blocked: n('blocked'), failed: n('error'), wouldBlock: n('would_block'), overridden: n('overridden'), overriddenBlock: n('overridden_block') });
      bar.found = bar.masked + bar.passed + bar.overridden;
    }
    const sum = key => bars.reduce((total, bar) => total + bar[key], 0);
    drawSummary(sum);
    drawBars(hourly);
    const fact = (name, value, bad) => el('div', {}, el('dt', {}, name), el('dd', { className: bad ? 'bad' : '' }, value));
    const ms = value => value === null ? 'No checks' : value < 1000 ? `${number(value)} ms` : `${(value / 1000).toFixed(1)} s`;
    $('dash-facts').replaceChildren(fact('Detection now', detecting ? 'Working' : 'Not responding', !detecting), fact('Typical check', ms(data.typical_ms)),
      fact('Slowest 5% take over', ms(data.slow_ms)), fact('Failed checks', number(sum('failed')), sum('failed') > 0));
    drawRows($('dash-types'), data.types.map(t => [label(t.name), t.count]));
    drawRows($('dash-sources'), data.sources.map(s => [SOURCES[s.name] ?? s.name, s.count]));
    $('dash-close').replaceChildren(...data.close_calls.map(c => {
      const open = el('button', { type: 'button' }, 'Open');
      open.setAttribute('aria-label', `Open the check from ${when(c.at)}`);
      open.addEventListener('click', () => { openNext = c.check_id; location.hash = '#log'; });
      return el('tr', {}, el('td', {}, when(c.at)), el('td', {}, label(c.type)), el('td', {}, source(c)), el('td', {}, c.score.toFixed(2)),
        el('td', {}, cutoffs[c.type].toFixed(2)), el('td', {}, chip(c.action)), el('td', {}, open));
    }));
    $('dash-close-none').hidden = data.close_calls.length > 0;
    $('dash-message').textContent = `Updated ${new Date().toLocaleTimeString([], { hour12: false })}`;
  } catch (error) { if (ticket === dashTicket) $('dash-message').textContent = error.message && `${error.message} Any figures shown are from before.`; }
  finally {
    if (ticket === dashTicket) { $('dash-refresh').disabled = false; for (const part of parts) part.classList.remove('loading'); }
  }
}

function drawSummary(sum) {
  const total = sum('total'), found = sum('found'), share = found / total, passed = sum('passed');
  $('dash-title').textContent = !total ? 'No checks in this period' : !found ? 'No PHI found'
    : share > 0.4 ? `${Math.round(share * 100)}% of checks had PHI` : `1 in ${number(1 / share)} checks had PHI`;
  const text = [];
  if (total) text.push(`${number(found)} of ${number(total)} checks had PHI.`);
  if (sum('masked')) text.push(`${number(sum('masked'))} ${sum('masked') === 1 ? 'was' : 'were'} masked before Claude saw ${sum('masked') === 1 ? 'it' : 'them'}.`);
  if (sum('blocked')) text.push(`Another ${number(sum('blocked'))} ${sum('blocked') === 1 ? 'was' : 'were'} blocked.`);
  if (sum('overridden')) text.push(`${number(sum('overridden'))} reached Claude because someone chose Override.`);
  const logOnly = [...(passed ? [`${number(passed)} reached Claude unmasked`] : []), ...(sum('wouldBlock') ? [`${number(sum('wouldBlock'))} would have been blocked`] : [])];
  if (logOnly.length) text.push(`In log-only mode, ${logOnly.join(' and ')}.`);
  $('dash-summary').textContent = text.join(' ');
}

function drawBars(hourly) {
  const max = Math.max(1, ...bars.map(b => b.total)), few = bars.length <= 8, every = Math.ceil(bars.length / 8);
  const tallest = bars.findIndex(b => b.total === max);
  $('dash-unit').textContent = hourly ? 'Checks per hour' : 'Checks per day';
  $('dash-bars').replaceChildren(...bars.map((bar, i) => {
    const part = (count, name) => {
      const node = el('i', { className: name });
      node.style.height = `${Math.max(2, count / max * 250)}px`;
      return node;
    };
    return el('div', { className: 'bar' }, ...(bar.total && (few || i === tallest) ? [el('b', {}, number(bar.total))] : []),
      ...(bar.total > bar.found ? [part(bar.total - bar.found, 'rest')] : []), ...(bar.found ? [part(bar.found, 'found')] : []),
      ...(few || i % every === 0 ? [el('span', {}, bar.name)] : []));
  }));
  $('dash-table').replaceChildren(...bars.map(b => el('tr', {}, el('td', {}, b.name), ...[b.total, b.found, b.blocked, b.failed].map(n => el('td', { className: 'number' }, number(n))))));
}

function drawRows(box, rows) {
  const shown = rows.length > 8 ? [...rows.slice(0, 7), ['Other', rows.slice(7).reduce((total, r) => total + r[1], 0)]] : rows;
  const max = Math.max(1, ...shown.map(r => r[1]));
  box.replaceChildren(...shown.map(([name, count]) => {
    const fill = el('i');
    fill.style.width = `${count / max * 100}%`;
    return el('div', { className: 'row' }, el('span', { title: name }, name), el('div', {}, fill), el('b', {}, number(count)));
  }));
  if (!rows.length) box.append(el('p', { className: 'quiet' }, 'Nothing found in this period.'));
}

function hideTip() {
  $('dash-bars').children[tipAt]?.classList.remove('on');
  tipAt = -1;
  $('dash-tip').hidden = true;
}
function showTip(i) {
  if (i === tipAt || !bars[i]) return;
  hideTip();
  tipAt = i;
  const bar = bars[i], node = $('dash-bars').children[i], tip = $('dash-tip');
  const line = (name, count) => el('div', {}, el('span', {}, name), el('b', {}, number(count)));
  node.classList.add('on');
  tip.replaceChildren(el('div', {}, bar.name), line('Checks', bar.total), line('PHI found', bar.found), ...[['Masked', bar.masked], ['Passed, log only', bar.passed], ['Overridden', bar.overridden + bar.overriddenBlock], ['Blocked', bar.blocked],
    ['Would block', bar.wouldBlock], ['Failed', bar.failed]].filter(r => r[1]).map(r => line(...r)));
  tip.hidden = false;
  // Beside the bar, on whichever side has room.
  const right = node.offsetLeft + node.offsetWidth + 6;
  tip.style.left = `${Math.max(0, right + tip.offsetWidth <= $('dash-plot').clientWidth ? right : node.offsetLeft - tip.offsetWidth - 6)}px`;
}
$('dash-bars').addEventListener('pointermove', e => {
  const box = $('dash-bars').getBoundingClientRect();
  showTip(Math.min(bars.length - 1, Math.max(0, Math.floor((e.clientX - box.left) / box.width * bars.length))));
});
$('dash-bars').addEventListener('pointerleave', hideTip);
$('dash-plot').addEventListener('blur', hideTip);
$('dash-plot').addEventListener('keydown', e => {
  const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
  if (e.key === 'Escape') hideTip();
  if (!step || !bars.length) return;
  e.preventDefault();
  showTip(tipAt < 0 ? (step > 0 ? 0 : bars.length - 1) : Math.min(bars.length - 1, Math.max(0, tipAt + step)));
});
$('dash-filters').addEventListener('submit', e => { e.preventDefault(); loadDashboard(); });
for (const id of ['dash-period', 'dash-user']) $(id).addEventListener('change', loadDashboard);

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
