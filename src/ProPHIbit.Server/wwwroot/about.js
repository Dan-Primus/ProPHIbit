'use strict';
// The Release notes and About pages. app.js passes in its helpers and gets back two load functions.
globalThis.aboutPages = ({ $, el, call }) => {
  const day = iso => new Date(iso).toLocaleDateString([], { year: 'numeric', month: 'long', day: 'numeric' });

  // Commit messages are wrapped by hand: join the lines, and keep blank lines and "- " lists.
  function drawText(text) {
    const nodes = [];
    for (const block of text.split(/\n\s*\n/).filter(b => b.trim())) {
      let list = null, last = null;
      for (const line of block.split('\n').map(l => l.trim()).filter(Boolean)) {
        if (/^[-*] /.test(line)) {
          if (!list) nodes.push(list = el('ul'));
          list.append(last = el('li', {}, line.slice(2)));
        } else if (last) last.append(` ${line}`);
        else nodes.push(last = el('p', {}, line));
      }
    }
    return nodes;
  }

  async function loadNotes() {
    const message = $('notes-message');
    message.textContent = 'Loading…';
    try {
      const { commits } = await call('release-notes');
      const days = [];
      for (const commit of commits) {
        const name = day(commit.at);
        if (days.at(-1)?.name !== name) days.push({ name, commits: [] });
        days.at(-1).commits.push(commit);
      }
      $('notes-list').replaceChildren(...days.map(d => el('section', {}, el('h2', {}, d.name), ...d.commits.map(c =>
        el('article', {}, el('h3', {}, c.title), ...drawText(c.text),
          el('p', { className: 'quiet small' }, `${new Date(c.at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}, commit ${c.id}`))))));
      message.textContent = commits.length ? '' : 'This server was built without its list of changes.';
    } catch (error) { message.textContent = error.message; }
  }

  const drawPart = part => el('li', {}, part.name, ' ', ...(part.version ? [el('span', { className: 'version' }, part.version)] : []),
    ...(part.repeated ? [el('span', { className: 'quiet small' }, ' (its own dependencies are listed above)')] : []),
    ...(part.parts.length ? [el('ul', {}, ...part.parts.map(drawPart))] : []));

  async function loadAbout() {
    const message = $('about-message');
    message.textContent = 'Loading…';
    try {
      const { commit, commit_at, parts } = await call('about');
      $('about-version').textContent = commit ? `Version ${commit}, ${day(commit_at)}` : '';
      $('about-parts').replaceChildren(...parts.map(part => el('section', {},
        el('h3', {}, part.name, ' ', el('span', { className: 'version' }, part.version ?? 'version unknown')),
        el('ul', { className: 'tree' }, ...part.parts.map(drawPart)))));
      message.textContent = '';
    } catch (error) { message.textContent = error.message; }
  }

  return { loadNotes, loadAbout };
};
