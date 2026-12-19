'use strict';
// The rules page. app.js passes in its helpers and gets back load() and clear().
globalThis.rulesPage = ({ $, el, label, withMarks, call, when }) => {
  const SAVE_AFTER_MS = 800;
  let page = null, draft = null, basedOn = '', isChanged = false, ticket = 0, saveTimer, nextId = 0;
  let previewTimer, previewing = false, previewAgain = false, edits = 0;

  const cutoff = value => Number(value).toFixed(2);
  const copy = value => JSON.parse(JSON.stringify(value));
  const lines = text => [...new Set(text.split('\n').map(line => line.trim()).filter(Boolean))];
  const button = (text, action, props = {}) => {
    const node = el('button', { type: 'button', ...props }, text);
    node.addEventListener('click', action);
    return node;
  };
  const field = (name, input, className = '') => {
    input.id ||= `rule-field-${nextId++}`;
    return el('div', { className }, el('label', { htmlFor: input.id }, name), input);
  };
  const numberInput = (value, min, change) => {
    const input = el('input', { type: 'number', min, max: 1, step: 0.05, value });
    input.addEventListener('input', () => { change(Number(input.value)); changed(); });
    return input;
  };
  const typeSelect = (types, value) => {
    const select = el('select', {}, ...types.map(t => el('option', { value: t }, label(t))));
    if (value) select.value = value;
    return select;
  };

  async function load() {
    const mine = ++ticket;
    $('rules-message').textContent = 'Loading…';
    try {
      const data = await call('rules');
      if (mine !== ticket) return;
      page = data;
      isChanged = data.draft !== null;
      draft = copy(data.draft ?? data.current);
      basedOn = data.draft_based_on ?? data.current.version;
      hideResult();
      draw();
      $('rules-message').textContent = '';
    } catch (error) { if (mine === ticket) $('rules-message').textContent = error.message; }
  }

  function clear() {
    ticket++;
    clearTimeout(saveTimer);
    clearTimeout(previewTimer);
    page = draft = null;
    for (const id of ['rules-summary', 'rules-message', 'rules-types', 'rules-patterns', 'rules-catch', 'rules-versions', 'rules-examples', 'rules-try-result', 'rules-live-examples', 'rules-live-status', 'rules-image-result', 'rules-changes', 'rules-differences', 'rules-scores', 'rules-problem-list'])
      $(id).replaceChildren();
    for (const id of ['rules-ignore', 'rules-note', 'rules-image-file', 'example-text', 'example-parts', 'rules-new-type']) $(id).value = '';
    $('rules-try-text').value = $('rules-try-text').defaultValue;
    hideResult();
  }

  // Drafts

  function changed() {
    isChanged = true;
    hideResult();
    drawHeader();
    $('rules-message').textContent = 'Saving draft…';
    clearTimeout(saveTimer);
    saveTimer = setTimeout(save, SAVE_AFTER_MS);
    previewSoon();
  }

  async function save() {
    const mine = ticket;
    try {
      await call('rules/draft', { rules: draft, based_on: basedOn });
      if (mine === ticket) $('rules-message').textContent = 'Draft saved. It isn\'t in force until you publish it.';
    } catch (error) { if (mine === ticket) $('rules-message').textContent = `${error.message} Your changes are only on this page.`; }
  }

  function hideResult() { $('rules-result').hidden = $('rules-problems').hidden = true; }

  function showProblems(error) {
    $('rules-result').hidden = true;
    $('rules-problems').hidden = false;
    $('rules-problem-title').textContent = error.message;
    $('rules-problem-list').replaceChildren(...(error.problems ?? []).map(p => el('li', {}, p)));
    $('rules-problems').scrollIntoView({ block: 'nearest' });
  }

  // Drawing

  function draw() {
    drawHeader(); drawTypes(); drawPatterns(); drawWords(); drawExamples(page.examples); drawVersions();
  }

  function drawHeader() {
    const now = page.versions[0];
    $('rules-title').textContent = isChanged ? 'Draft rules' : 'Detection rules';
    $('rules-summary').textContent = `Version ${page.current.version} is in force, published ${when(now.at)} by ${now.published_by}.`;
    $('rules-discard').hidden = !isChanged;
    $('rules-outdated').hidden = !isChanged || basedOn === page.current.version;
  }

  function drawTypes() {
    const off = new Set(draft.off ?? []);
    $('rules-types').replaceChildren(...Object.keys(draft.types).map(type => {
      const on = el('input', { type: 'checkbox', checked: !off.has(type), ariaLabel: `Look for ${label(type)}` });
      on.addEventListener('change', () => {
        if (on.checked) off.delete(type); else off.add(type);
        draft.off = [...off];
        row.classList.toggle('off', !on.checked);
        changed();
      });
      const input = numberInput(draft.types[type], 0.05, value => { draft.types[type] = value; });
      input.ariaLabel = `Cutoff for ${label(type)}`;
      const patterns = draft.patterns.filter(p => p.type === type).length, words = draft.always_catch[type]?.length ?? 0;
      const found = [...(page.built_in.includes(type) ? ['Built in'] : []), ...(patterns ? [`${patterns} pattern${patterns > 1 ? 's' : ''}`] : []), ...(words ? ['Word list'] : [])];
      const row = el('tr', { className: off.has(type) ? 'off' : '' }, el('td', {}, on), el('td', {}, el('b', {}, label(type)), el('code', {}, type)), el('td', {}, input), el('td', {}, found.join(', ') || 'Nothing yet'),
        el('td', {}, ...(type in page.current.types ? [] : [button('Remove', () => {
          delete draft.types[type]; delete draft.always_catch[type];
          draft.patterns = draft.patterns.filter(p => p.type !== type);
          draft.off = (draft.off ?? []).filter(t => t !== type);
          drawTypes(); drawPatterns(); drawWords(); changed();
        })])));
      return row;
    }));
    $('rules-type-names').replaceChildren(...page.built_in.filter(t => !(t in draft.types)).map(t => el('option', { value: t })));
  }

  function drawPatterns() {
    const types = Object.keys(draft.types);
    $('rules-patterns').replaceChildren(...draft.patterns.map((pattern, i) => {
      const text = (value, change, props = {}) => {
        const input = el('input', { value: value ?? '', autocomplete: 'off', spellcheck: false, ...props });
        input.addEventListener('input', () => { change(input.value); changed(); });
        return input;
      };
      const type = typeSelect(types, pattern.type);
      type.addEventListener('change', () => { pattern.type = type.value; drawTypes(); changed(); });
      return el('fieldset', { className: 'pattern' }, el('legend', {}, `Pattern ${i + 1}`),
        field('Finds', type), field('Description', text(pattern.note, v => { pattern.note = v; }, { maxLength: 200 }), 'grow'),
        field('Pattern (regular expression)', text(pattern.regex, v => { pattern.regex = v; }, { maxLength: 500, className: 'code' }), 'full'),
        field('Score', numberInput(pattern.score, 0.05, v => { pattern.score = v; })),
        field('Nearby words that add 0.35', text((pattern.context ?? []).join(', '), v => { pattern.context = v.split(',').map(w => w.trim()).filter(Boolean); }), 'grow'),
        button('Remove', () => { draft.patterns.splice(i, 1); drawPatterns(); drawTypes(); changed(); }));
    }));
  }

  function drawWords() {
    $('rules-ignore').value = draft.always_ignore.join('\n');
    const lists = Object.entries(draft.always_catch);
    $('rules-catch').replaceChildren(...lists.map(([type, words]) => catchList(type, words)));
    $('rules-catch-type').replaceChildren(...typeSelect(Object.keys(draft.types).filter(t => !(t in draft.always_catch))).childNodes);
  }

  function catchList(type, words) {
    const area = el('textarea', { rows: 4, spellcheck: false, value: words.join('\n') });
    area.addEventListener('input', () => { draft.always_catch[type] = lines(area.value); changed(); });
    area.addEventListener('change', drawTypes);
    return field(`Always mask as ${label(type)}`, area);
  }

  function drawVersions() {
    $('rules-versions').replaceChildren(...page.versions.map((v, i) => el('tr', {}, el('td', {}, el('b', {}, v.version)), el('td', {}, when(v.at)), el('td', {}, v.published_by),
      el('td', { className: 'wide' }, ...withMarks(v.note)), el('td', {}, i === 0 ? 'In force' : button('Use as draft', () => restore(v.version), { ariaLabel: `Use version ${v.version} as a draft` })))));
  }

  async function restore(version) {
    if (isChanged && !confirm('Replace your draft with this version?')) return;
    const mine = ticket;
    try {
      const old = await call(`rules/versions/${encodeURIComponent(version)}`);
      if (mine !== ticket) return;
      draft = old;
      basedOn = page.current.version;
      drawTypes(); drawPatterns(); drawWords(); changed();
      $('rules').scrollIntoView();
    } catch (error) { showProblems(error); }
  }

  function drawExamples(examples) {
    page.examples = examples;
    previewSoon();
    const ordinary = examples.filter(e => !e.must_mask.length).length;
    $('rules-example-count').textContent = `${examples.length} examples: ${examples.length - ordinary} with details that must be masked, and ${ordinary} where nothing should be.`;
    $('rules-examples').replaceChildren(...examples.map(e => el('tr', {}, el('td', { className: 'wide' }, e.text), el('td', {}, e.must_mask.join(', ') || 'Nothing'),
      el('td', {}, button('Remove', async () => {
        if (!confirm('Remove this example? It can\'t be undone.')) return;
        try { drawExamples(await call(`rules/examples/${e.id}/remove`, {})); hideResult(); } catch (error) { $('example-message').textContent = error.message; }
      }, { ariaLabel: `Remove example: ${e.text.slice(0, 60)}` })))));
  }

  function showResult({ changes, report }) {
    $('rules-problems').hidden = true;
    $('rules-result').hidden = false;
    const row = (name, s) => el('tr', {}, el('th', { scope: 'row' }, name), el('td', { className: s.missed ? 'bad' : '' }, `${s.missed} of ${report.identifiers}`), el('td', {}, `${s.false_alarms} of ${report.ordinary}`));
    $('rules-scores').replaceChildren(row('In force now', report.now), row('This draft', report.draft));
    $('rules-changes').replaceChildren(...changes.map(c => el('li', {}, c.text, ...(c.loosens ? [' ', el('span', { className: 'chip would_block' }, 'Could let PHI through')] : []))));
    if (!changes.length) $('rules-changes').replaceChildren(el('li', {}, 'Nothing. This draft is the same as the rules in force.'));

    const describe = o => o.missed.length ? `Missed ${o.missed.join(', ')}` : o.false_alarms.length ? `False alarm: ${o.false_alarms.map(label).join(', ')}` : 'Right';
    const rank = r => r.draft.missed.length ? 0 : describe(r.now) !== describe(r.draft) ? 1 : 2;
    $('rules-differences').replaceChildren(...[...report.results].sort((a, b) => rank(a) - rank(b)).map(r =>
      el('tr', {}, el('td', { className: 'wide' }, r.text), el('td', {}, describe(r.now)), el('td', { className: r.draft.missed.length ? 'bad' : '' }, describe(r.draft)))));
    $('rules-differences-box').hidden = !report.results.length;

    $('rules-publish').hidden = !changes.length;
    $('rules-accept').checked = false;
    $('rules-accept').required = report.draft.missed > 0;
    $('rules-accept-box').hidden = !report.draft.missed;
    $('rules-accept-text').textContent = `I accept that these rules miss ${report.draft.missed} of the ${report.identifiers} details that must be masked.`;
    $('rules-publish-message').textContent = '';
    $('rules-result').scrollIntoView({ block: 'nearest' });
  }

  // Keeps a button from being pressed twice, and drops answers that arrive after the rules changed.
  async function run(node, busy, path, body, done, fail = showProblems) {
    const mine = ticket, sent = JSON.stringify(draft), text = node.textContent;
    node.disabled = true;
    node.textContent = busy;
    try {
      const data = await call(path, body);
      if (mine === ticket && sent === JSON.stringify(draft)) await done(data);
    } catch (error) { if (mine === ticket) fail(error); } finally { node.disabled = false; node.textContent = text; }
  }

  $('rules-test').addEventListener('click', e => { if (draft) run(e.target, 'Testing…', 'rules/test', { rules: draft }, showResult); });

  $('rules-discard').addEventListener('click', async () => {
    if (!confirm('Discard your draft? It can\'t be undone.')) return;
    clearTimeout(saveTimer);
    try { await call('rules/draft/discard', {}); await load(); } catch (error) { showProblems(error); }
  });

  $('rules-publish').addEventListener('submit', e => {
    e.preventDefault();
    clearTimeout(saveTimer);
    run(e.target.querySelector('button'), 'Testing and publishing…', 'rules/publish',
      { rules: draft, based_on: basedOn, note: $('rules-note').value, accept_misses: $('rules-accept').checked },
      async ({ version }) => {
        $('rules-note').value = '';
        await load();
        $('rules-message').textContent = `Version ${version} is in force. It applies from the next check.`;
      },
      error => { if (error.problems?.length) showProblems(error); else $('rules-publish-message').textContent = error.message; });
  });

  $('rules-add-type').addEventListener('submit', e => {
    e.preventDefault();
    const type = $('rules-new-type').value.trim().toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^[_0-9]+|_+$/g, '');
    if (!type || type in draft.types) { $('rules-new-type').select(); return; }
    draft.types[type] = 0.5;
    $('rules-new-type').value = '';
    // A type of our own needs something to find it.
    if (!page.built_in.includes(type)) draft.patterns.push({ type, regex: '', score: 0.5, context: [], note: '' });
    drawTypes(); drawPatterns(); drawWords(); changed();
  });

  $('rules-add-pattern').addEventListener('click', () => {
    draft.patterns.push({ type: Object.keys(draft.types)[0], regex: '', score: 0.5, context: [], note: '' });
    drawPatterns(); drawTypes(); changed();
    $('rules-patterns').lastElementChild.querySelector('select').focus();
  });

  $('rules-ignore').addEventListener('input', () => { draft.always_ignore = lines($('rules-ignore').value); changed(); });
  $('rules-add-catch').addEventListener('click', () => {
    const type = $('rules-catch-type').value;
    if (!type) return;
    draft.always_catch[type] = [];
    drawWords();
    $('rules-catch').lastElementChild.querySelector('textarea').focus();
  });

  // Live preview. One request at a time, so it can't hold up everyone's checks, and it always ends on the newest rules.

  function previewSoon() {
    edits++;
    $('rules-live-status').textContent = 'Updating…';
    clearTimeout(previewTimer);
    previewTimer = setTimeout(preview, 400);
  }

  async function preview() {
    if (!draft) return;
    if (previewing) { previewAgain = true; return; }
    previewing = true;
    const mine = ticket, edit = edits, rules = copy(draft), text = $('rules-try-text').value, status = $('rules-live-status');
    const isOld = () => mine !== ticket || edit !== edits;
    const show = (name, masked) => el('div', {}, el('b', {}, name), el('div', { className: 'content' }, ...withMarks(masked)));
    try {
      if (text.trim()) {
        const data = await call('rules/try', { rules, text });
        if (isOld()) return;
        $('rules-try-result').replaceChildren(...(isChanged ? [show('In force now', data.now), show('This draft', data.draft)] : [show('Result', data.now)]));
      } else $('rules-try-result').replaceChildren();

      if (!isChanged) $('rules-live-examples').replaceChildren();
      else {
        status.textContent = 'Checking the test examples…';
        const { report } = await call('rules/test', { rules });
        if (isOld()) return;
        showLiveExamples(report);
      }
      status.textContent = 'Up to date.';
    } catch (error) {
      if (isOld()) return;
      // Old results would look as if they were for these rules.
      $('rules-try-result').replaceChildren();
      $('rules-live-examples').replaceChildren();
      status.textContent = [error.message, ...(error.problems ?? [])].join(' ');
    } finally {
      previewing = false;
      if (previewAgain) { previewAgain = false; preview(); }
    }
  }

  function showLiveExamples(report) {
    const leaks = report.results.flatMap(r => r.draft.missed.filter(part => !r.now.missed.includes(part)));
    const more = leaks.length - 5;
    $('rules-live-examples').replaceChildren(el('b', {}, 'Test examples'),
      el('p', {}, `Details missed: ${report.draft.missed} of ${report.identifiers} (${report.now.missed} now). False alarms: ${report.draft.false_alarms} of ${report.ordinary} (${report.now.false_alarms} now).`),
      ...(leaks.length ? [el('p', { className: 'bad' }, 'These would newly get through:'), el('ul', {}, ...leaks.slice(0, 5).map(part => el('li', {}, part)), ...(more > 0 ? [el('li', {}, `and ${more} more`)] : []))] : []));
  }

  $('rules-try-text').addEventListener('input', previewSoon);

  // Drawn on a canvas, because the page's security policy allows no images from outside the server.
  async function picture(name, blob) {
    const image = await createImageBitmap(blob);
    const canvas = el('canvas', { width: image.width, height: image.height });
    canvas.getContext('2d').drawImage(image, 0, 0);
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', name);
    return el('div', {}, el('b', {}, name), canvas);
  }
  $('rules-image').addEventListener('submit', async e => {
    e.preventDefault();
    const file = $('rules-image-file').files[0], result = $('rules-image-result'), submit = e.target.querySelector('button'), mine = ticket;
    if (!file) return;
    submit.disabled = true;
    result.replaceChildren(el('p', {}, 'Trying…'));
    try {
      if (file.size > 2_500_000) throw new Error('Choose a PNG or JPEG image of up to 2.5 MB.');
      const data = await call('rules/try-image', { image: new Uint8Array(await file.arrayBuffer()).toBase64() });
      const pictures = [await picture('Blacked out', new Blob([Uint8Array.fromBase64(data.image)])), await picture('Original', file)];
      if (mine === ticket) result.replaceChildren(...pictures);
    } catch (error) { if (mine === ticket) result.replaceChildren(el('p', { className: 'bad' }, error.message)); }
    finally { submit.disabled = false; }
  });

  $('example-form').addEventListener('submit', async e => {
    e.preventDefault();
    const mine = ticket;
    $('example-message').textContent = '';
    try {
      const examples = await call('rules/examples', { text: $('example-text').value, must_mask: lines($('example-parts').value) });
      if (mine !== ticket) return;
      drawExamples(examples);
      hideResult();
      e.target.reset();
      $('example-message').textContent = 'Example added.';
    } catch (error) { if (mine === ticket) $('example-message').textContent = error.message; }
  });

  return { load, clear };
};
