'use strict';
// The users page. app.js passes in its helpers and gets back load() and clear().
globalThis.usersPage = ({ $, el, call }) => {
  const ROLES = {
    viewer: ['Viewer', 'See the dashboard, search the log and see masked text'],
    investigator: ['Investigator', 'Also see figures for one person, and reveal originals after giving a reason'],
    'rule-manager': ['Rule manager', 'Edit, test and publish detection rules'],
    administrator: ['Administrator', 'Manage users and read the audit trail']
  };
  let page = null, me = '', ticket = 0;

  const roleName = role => ROLES[role]?.[0] ?? role;
  const day = iso => new Date(iso).toLocaleDateString([], { year: 'numeric', month: 'short', day: 'numeric' });
  const button = (text, action, props = {}) => {
    const node = el('button', { type: 'button', ...props }, text);
    node.addEventListener('click', action);
    return node;
  };
  const roleBoxes = (chosen, describe) => page.all_roles.map(role => el('label', { className: 'check' },
    el('input', { type: 'checkbox', value: role, checked: chosen.includes(role) }),
    el('span', {}, roleName(role), ...(describe ? [el('span', { className: 'role-help' }, ROLES[role]?.[1] ?? '')] : []))));
  const chosenRoles = node => [...node.querySelectorAll('input:checked')].map(box => box.value);

  async function load(name) {
    me = name;
    const mine = ++ticket;
    hideSecret();
    $('account-message').textContent = $('token-message').textContent = '';
    $('users-message').textContent = 'Loading…';
    try {
      const data = await call('users');
      if (mine !== ticket) return;
      page = data;
      $('account-roles').replaceChildren(...roleBoxes([], true));
      draw();
      $('users-message').textContent = '';
    } catch (error) { if (mine === ticket) $('users-message').textContent = error.message; }
  }

  function clear() {
    ticket++;
    page = null; me = '';
    hideSecret();
    for (const id of ['users-message', 'account-rows', 'token-rows', 'account-roles', 'users-disabled-count', 'account-message', 'token-message']) $(id).replaceChildren();
    $('account-form').reset(); $('token-form').reset(); $('users-disabled').checked = false;
  }

  // Passwords and tokens

  function hideSecret() { $('users-secret').hidden = true; $('users-secret-value').textContent = $('users-secret-copied').textContent = ''; }

  function showSecret(title, help, secret) {
    $('users-secret-title').textContent = title;
    $('users-secret-help').textContent = help;
    $('users-secret-value').textContent = secret;
    $('users-secret-copied').textContent = '';
    $('users-secret').hidden = false;
    $('users-secret').scrollIntoView({ block: 'center' });
    $('users-secret-copy').focus();
  }
  const showPassword = data => showSecret(`Password for ${data.name}`, 'They need it to sign in to this website. Give it to them privately. It is shown only once.', data.secret);
  const showToken = data => showSecret(`Token for ${data.name}`, 'It goes in the ProPHIbit plugin\'s settings, as the access token. Give it to them privately. It is shown only once.', data.secret);

  $('users-secret-done').addEventListener('click', hideSecret);
  addEventListener('hashchange', hideSecret); // nothing secret stays behind when another page opens
  $('users-secret-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('users-secret-value').textContent);
      $('users-secret-copied').textContent = 'Copied.';
    } catch {
      getSelection().selectAllChildren($('users-secret-value'));
      $('users-secret-copied').textContent = 'Press Ctrl+C to copy it.';
    }
  });

  // Runs one change, shows its result, then reads the list again so the page matches the server.
  async function change(node, message, path, body, done) {
    const mine = ticket;
    node.disabled = true;
    hideSecret();
    $(message).textContent = '';
    try {
      const data = await call(path, body);
      if (mine !== ticket) return;
      done(data); // first, because a password or token can't be shown again
      const fresh = await call('users');
      if (mine !== ticket) return;
      page = fresh;
      draw();
    } catch (error) { if (mine === ticket) $(message).textContent = error.message; } finally { node.disabled = false; }
  }

  // Drawing

  function draw() {
    const visible = list => list.filter(u => $('users-disabled').checked || !u.disabled_at);
    const none = text => el('tr', {}, el('td', { colSpan: 4, className: 'quiet' }, text));
    const accounts = visible(page.accounts), tokens = visible(page.tokens);
    $('users-disabled-count').textContent = `Show disabled (${[...page.accounts, ...page.tokens].filter(u => u.disabled_at).length})`;
    $('account-rows').replaceChildren(...(accounts.length ? accounts.map(accountRow) : [none('No accounts.')]));
    $('token-rows').replaceChildren(...(tokens.length ? tokens.map(tokenRow) : [none('No tokens.')]));
  }

  const status = user => user.disabled_at ? `Disabled ${day(user.disabled_at)}` : `Added ${day(user.created_at)}`;
  const userRow = (user, middle, actions) => el('tr', { className: user.disabled_at ? 'off' : '' },
    el('td', {}, el('b', {}, user.name)), middle, el('td', {}, status(user)), actions);

  function accountRow(account) {
    const { name } = account, roles = el('td', { className: 'wide' }, account.roles.map(roleName).join(', ')), actions = el('td', { className: 'actions' });
    const say = text => () => { $('account-message').textContent = text; };
    const row = userRow(account, roles, actions);
    if (name.toLowerCase() === me.toLowerCase()) { actions.append(el('span', { className: 'quiet small' }, 'This is you')); return row; }

    const password = button(account.disabled_at ? 'Enable' : 'New password', () => {
      if (account.disabled_at || confirm(`Replace ${name}'s password? The old one stops working, and they are signed out.`))
        change(password, 'account-message', 'users/accounts/password', { name }, showPassword);
    }, { ariaLabel: account.disabled_at ? `Enable ${name} with a new password` : `New password for ${name}` });
    if (account.disabled_at) { actions.append(password); return row; }

    const edit = button('Change roles', () => {
      const boxes = el('div', { className: 'role-boxes' }, ...roleBoxes(account.roles, false));
      const save = button('Save roles', () => change(save, 'account-message', 'users/accounts/roles', { name, roles: chosenRoles(boxes) }, say(`${name}'s roles are changed. They need to sign in again.`)));
      roles.replaceChildren(boxes);
      actions.replaceChildren(save, button('Cancel', draw));
      boxes.querySelector('input').focus();
    }, { ariaLabel: `Change roles for ${name}` });
    const disable = button('Disable', () => {
      if (confirm(`Disable ${name}? They are signed out at once and can't sign in.`))
        change(disable, 'account-message', 'users/accounts/disable', { name }, say(`${name} is disabled.`));
    }, { ariaLabel: `Disable ${name}` });
    actions.append(edit, password, disable);
    return row;
  }

  function tokenRow(user) {
    const { name } = user, actions = el('td', { className: 'actions' });
    if (!user.is_admin) {
      const replace = button(user.disabled_at ? 'Enable' : 'New token', () => {
        if (user.disabled_at || confirm(`Replace ${name}'s token? ProPHIbit blocks their prompts until they enter the new one.`))
          change(replace, 'token-message', 'users/tokens', { name, replace: true }, showToken);
      }, { ariaLabel: user.disabled_at ? `Enable ${name} with a new token` : `New token for ${name}` });
      actions.append(replace);
    }
    if (!user.disabled_at) {
      const disable = button('Disable', () => {
        if (confirm(`Disable ${name}'s token? ProPHIbit blocks all their prompts until they have a new one.`))
          change(disable, 'token-message', 'users/tokens/disable', { name }, () => { $('token-message').textContent = `${name}'s token is disabled.`; });
      }, { ariaLabel: `Disable token for ${name}` });
      actions.append(disable);
    }
    return userRow(user, el('td', { className: 'wide' }, user.is_admin ? 'Checks, and changing settings' : 'Checks'), actions);
  }

  $('users-disabled').addEventListener('change', () => { if (page) draw(); });
  $('account-form').addEventListener('submit', e => {
    e.preventDefault();
    change(e.target.querySelector('button'), 'account-message', 'users/accounts', { name: $('account-name').value, roles: chosenRoles($('account-roles')) },
      data => { e.target.reset(); showPassword(data); });
  });
  $('token-form').addEventListener('submit', e => {
    e.preventDefault();
    change(e.target.querySelector('button'), 'token-message', 'users/tokens', { name: $('token-name').value, replace: false }, data => { e.target.reset(); showToken(data); });
  });

  return { load, clear };
};
