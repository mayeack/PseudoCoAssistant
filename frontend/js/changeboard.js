/* Change Board (docs/patchbot.md): a person approves or rejects PatchBot's changes. */
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  let scope = 'awaiting';
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') n.className = v; else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return n;
  }
  async function api(path, opts) {
    const o = Object.assign({ headers: { Accept: 'application/json' }, credentials: 'same-origin' }, opts || {});
    if (o.json !== undefined) { o.method = 'POST'; o.body = JSON.stringify(o.json); o.headers['Content-Type'] = 'application/json'; delete o.json; }
    const r = await fetch('/api/patchbot' + path, o);
    let body = null; try { body = await r.json(); } catch (e) { body = null; }
    if (!r.ok) { const err = new Error((body && body.detail) || ('HTTP ' + r.status)); err.status = r.status; throw err; }
    return body;
  }
  async function boot(override) {
    const me = override || await api('/me');
    if (!me.initiator) {
      $('board').hidden = true; $('whoPanel').hidden = false;
      const list = $('personaList'); list.textContent = '';
      if (me.duo_mode) { $('whoHelp').textContent = 'Sign in with Duo to review changes.'; list.append(el('a', { href: '/login/duo?next=/change-board-ui', class: 'pb-btn pb-btn-primary', text: 'Sign in with Duo' })); return; }
      me.personas.forEach((p) => list.append(el('button', { type: 'button', class: 'pb-persona', onclick: async () => { await api('/persona', { json: { username: p.username } }); boot(); } },
        el('b', { text: p.username }), el('span', { text: p.role_label }))));
      return;
    }
    $('whoPanel').hidden = true; $('board').hidden = false;
    const chip = $('whoChip'); chip.hidden = false;
    chip.textContent = me.initiator.role_label + ' · ' + me.initiator.username + (me.initiator.auth_method === 'duo' ? ' · Duo' : ' · role map · Switch');
    // Role-map personas switch here (the requester hands the change to an approver); with Duo the sign-in decides.
    chip.onclick = me.duo_mode ? null : () => boot(Object.assign({}, me, { initiator: null }));
    load();
  }
  let loadSeq = 0;
  async function load(focus) {
    // Only the newest request may draw: a slower reload (after Approve, or the
    // 8 s refresh) must not overwrite the tab the person just picked.
    const seq = ++loadSeq;
    const data = await api('/changes?scope=' + scope);
    if (seq !== loadSeq) return;
    applyOnApproval = data.apply_on_approval === true;
    $('boardHelp').textContent = data.can_decide ? 'You can approve or reject changes you did not request.' : 'Your role can read changes; a Change Approver decides them.';
    drawEstate(data.estate);
    const ul = $('changes'); ul.textContent = '';
    data.changes.forEach((c) => ul.append(card(c, data.can_decide, data.initiator.username)));
    // The Estate tab is the server table only, so it has no "No changes here." line.
    $('emptyChanges').hidden = data.changes.length > 0 || !!data.estate;
    const hash = focus || decodeURIComponent((location.hash || '').slice(1));
    if (hash) { const t = document.getElementById('chg-' + hash); if (t) t.scrollIntoView({ block: 'center' }); }
  }
  // The Estate tab: every server of the shared estate Splunk SOAR patches, read live (/changes?scope=estate).
  // Patch status comes from the installed package versions, so it shows before any scan. The tab lists no
  // changes; a server's open change links to its card on the All tab.
  const PATCH = { patched: ['pill-ok', 'Patched'], partial: ['pill-amber', 'Partly patched'], unpatched: ['pill-deny', 'Unpatched'] };
  const OPEN_STATUS = { draft: 'drafted', awaiting_approval: 'awaiting approval', approved: 'approved, not applied yet' };
  function drawEstate(view) {
    $('estate').hidden = !view;
    if (!view) return;
    const t = view.totals || {};
    const need = (t.partial || 0) + (t.unpatched || 0);
    $('estateTitle').textContent = 'Shared estate · ' + view.estate_owner;
    $('estateSummary').textContent = 'The servers Splunk SOAR patches: ' + (t.servers || 0) + ' servers, ' + (t.patched || 0)
      + ' fully patched, ' + need + ' need patching, ' + (t.open_cves || 0) + ' open CVEs.';
    const body = $('estateRows'); body.textContent = '';
    (view.servers || []).forEach((s) => body.append(serverRow(s)));
  }
  function serverRow(s) {
    const cves = s.cves || [];
    const open = (s.open_cves || []).length;
    const patch = PATCH[s.patch_status] || PATCH.unpatched;
    const count = !cves.length ? 'no known CVEs'
      : open ? open + ' of ' + cves.length + ' CVE' + (cves.length === 1 ? '' : 's') + ' open'
        : (cves.length === 1 ? '1 CVE fixed' : 'all ' + cves.length + ' CVEs fixed');
    return el('tr', {},
      el('td', {}, el('b', { text: s.name }), el('div', { class: 'pb-small pb-muted', text: s.purpose + ' · ' + s.environment + ' · ' + s.os })),
      el('td', {}, el('span', { class: 'pb-pill ' + (s.publicly_exposed ? 'pill-amber' : 'pill-grey'), text: s.publicly_exposed ? 'Internet-facing' : 'Internal' })),
      el('td', {}, el('span', { class: 'pb-pill ' + patch[0], text: patch[1] }), el('div', { class: 'pb-small pb-muted', text: count }),
        (s.pending_changes || []).map((c) => el('div', { class: 'pb-small' },
          el('a', { href: '#' + c.id, text: c.id, onclick: (e) => { e.preventDefault(); show('all', c.id); } }), ' ' +(OPEN_STATUS[c.status] || c.status.replace('_', ' '))))),
      el('td', {}, cves.length
        ? el('div', { style: 'display:flex;flex-wrap:wrap;gap:4px' }, cves.map((c) => el('span', {
          class: 'pb-pill ' + (c.open ? 'pill-deny' : 'pill-ok'), text: c.cve,
          title: (c.short || c.cve) + ' · ' + c.package + ' ' + c.installed_version + (c.open ? ' (fixed in ' + c.fixed_version + ')' : ' (fixed)') })))
        : el('span', { class: 'pb-small pb-muted', text: 'none' })));
  }
  // Standard changes are pre-approved by their template; normal changes wait for a Change Approver.
  const std = (c) => c.change_model === 'standard';
  // Who applies an approved normal change that Splunk SOAR opened (PATCHBOT_APPLY_ON_APPROVAL; /changes says which):
  // Splunk SOAR's apply change action (false, the default, and when /changes leaves it out), or PatchBot on the
  // approval itself (true).
  let applyOnApproval = false;
  const ONCE_APPROVED = { true: 'PatchBot runs it once approved', false: 'Splunk SOAR applies it once approved' };
  const WAITING_FOR_SOAR = 'approved, waiting for Splunk SOAR to apply it';
  const fromSoar = (c) => !!c.auto_execute && !std(c);
  // Approved here and not applied yet: with apply-on-approval off that is the normal state until Splunk SOAR asks.
  const waitingForSoar = (c) => fromSoar(c) && c.status === 'approved' && !applyOnApproval;
  function pill(c) {
    const cls = { awaiting_approval: 'pill-blue', approved: 'pill-ok', rejected: 'pill-deny', closed: 'pill-grey', withdrawn: 'pill-grey', expired: 'pill-amber' }[c.status] || 'pill-grey';
    return el('span', { class: 'pb-pill ' + cls, text: waitingForSoar(c) ? WAITING_FOR_SOAR : c.status.replace('_', ' ') });
  }
  // The change window with its date (UTC). A normal change's window opens when it is approved;
  // an approved change whose window has closed is marked expired (its patches are steered back).
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function day(iso) { const d = new Date(iso); return isNaN(d) ? '' : d.getUTCDate() + ' ' + MONTHS[d.getUTCMonth()] + ' ' + d.getUTCFullYear(); }
  function windowText(c) {
    if (!c.window_start || !c.window_end) {
      return c.status === 'awaiting_approval' || c.status === 'draft' ? 'window opens when approved (2 hours)' : 'no window';
    }
    const start = day(c.window_start), end = day(c.window_end);
    const expired = c.window_expired === true || (c.window_expired === undefined && c.status === 'approved' && Date.parse(c.window_end) < Date.now());
    return 'window ' + start + ' ' + c.window_start.slice(11, 16) + '–' + (end !== start ? end + ' ' : '') + c.window_end.slice(11, 16) + ' UTC'
      + (expired ? ' · expired: run patch servers again for a new change' : '');
  }
  // Reject asks twice, in the page: a reject ends the change for everyone on this board.
  const armed = new Set();
  function model(c) {
    return el('div', { class: 'pb-small' },
      el('span', { class: 'pb-pill ' + (std(c) ? 'pill-ok' : 'pill-blue'), text: std(c) ? 'Standard change' : 'Normal change' }), ' ',
      std(c) ? 'Pre-approved under ' + (c.template || 'a standard change template') + (c.template_title ? ': ' + c.template_title + '.' : '.')
          : (c.status === 'awaiting_approval' ? 'A Change Approver decides it on this board.' : 'A Change Approver decided it on this board.'));
  }
  function card(c, canDecide, me) {
    const noteId = 'note-' + c.id;
    const li = el('li', { id: 'chg-' + c.id, class: 'pb-card', style: 'display:grid;gap:6px' },
      el('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:center' },
        el('b', { text: c.id + ' · ' + c.cve + ' · ' + (c.priority || '') }), pill(c)),
      model(c),
      (c.es_requested_by || c.investigation_id) ? el('div', { class: 'pb-small pb-muted', text: 'Opened from Splunk SOAR' + (c.es_requested_by ? ' for ' + c.es_requested_by : '') + (c.investigation_id ? ' · ES investigation ' + c.investigation_id : '') + (fromSoar(c) && c.status === 'awaiting_approval' ? ' · ' + ONCE_APPROVED[applyOnApproval] : '') }) : null,
      el('div', { class: 'pb-small', text: 'Hosts: ' + c.servers.join(', ') + ' · ' + c.environment + ' · ' + windowText(c) }),
      el('div', { class: 'pb-small', text: 'Requested by ' + c.requested_by + ' (' + (c.requester_role || '').replace(/_/g, ' ') + ') for the estate of ' + c.owner }),
      el('div', { class: 'pb-msg', text: c.plan || '' }),
      c.approver ? el('div', { class: 'pb-small pb-muted', text: (c.status === 'rejected' ? 'Rejected' : 'Approved') + ' by ' + c.approver + (c.decision_note ? ': ' + c.decision_note : '') }) : null);
    if (canDecide && c.status === 'awaiting_approval') {
      const self = c.requested_by === me;
      const msg = el('div', { class: 'pb-small', role: 'status' });
      const act = async (decision) => {
        try { await api('/changes/' + c.id + '/decision', { json: { decision, note: document.getElementById(noteId).value } }); load(); }
        catch (e) { msg.className = 'pb-banner'; msg.textContent = e.message; }
      };
      const REJECT_WARNING = 'Rejecting ends ' + c.id + ' for everyone on this board. To patch these servers afterwards, PatchBot has to open a new change (run patch servers again). Click Confirm reject to reject it.';
      const reject = el('button', { type: 'button', class: 'pb-btn', text: 'Reject' });
      const disarm = () => { armed.delete(c.id); reject.textContent = 'Reject'; reject.className = 'pb-btn'; if (msg.textContent === REJECT_WARNING) msg.textContent = ''; };
      reject.addEventListener('click', () => {
        if (!armed.has(c.id)) {           // first click: ask, in the page (never window.confirm)
          armed.add(c.id);
          reject.textContent = 'Confirm reject';
          reject.className = 'pb-btn pb-btn-danger';
          msg.className = 'pb-small'; msg.textContent = REJECT_WARNING;
          if (typeof setTimeout === 'function') setTimeout(() => { if (armed.has(c.id)) disarm(); }, 10000);
          return;
        }
        armed.delete(c.id);
        act('reject');
      });
      li.append(el('div', { class: 'pb-note' }, el('label', { for: noteId, class: 'sr-only', text: 'Decision note' }),
        el('input', { id: noteId, type: 'text', maxlength: '1000', placeholder: 'Decision note' }),
        el('button', { type: 'button', class: 'pb-btn pb-btn-primary', text: 'Approve', onclick: () => { disarm(); act('approve'); } }),
        reject), msg);
      if (self) msg.textContent = 'You requested this change, so the Change Board will refuse your approval.';
    }
    return li;
  }
  // Picks a tab; focus is a change id to scroll to once that tab has drawn.
  function show(s, focus) {
    scope = s;
    document.querySelectorAll('.pb-toggle button').forEach((x) => x.setAttribute('aria-pressed', String(x.dataset.scope === s)));
    load(focus);
  }
  document.querySelectorAll('.pb-toggle button').forEach((b) => b.addEventListener('click', () => show(b.dataset.scope)));
  // Reset estate asks twice, in the page (never window.confirm): it resets the shared estate for the whole room.
  const RESET_WARNING = 'Resetting puts every server of the shared estate back to unpatched, withdraws every open change and clears the firewall blocks, for everyone. Click Confirm reset to reset it.';
  let resetArmed = false;
  const resetBtn = $('resetEstate'), resetNote = $('resetNote');
  const say = (text, bad) => { resetNote.className = bad ? 'pb-banner' : 'pb-small'; resetNote.textContent = text; resetNote.hidden = !text; };
  const disarmReset = () => { resetArmed = false; resetBtn.textContent = 'Reset estate'; resetBtn.className = 'pb-btn pb-btn-quiet'; if (resetNote.textContent === RESET_WARNING) say(''); };
  resetBtn.addEventListener('click', async () => {
    if (!resetArmed) {
      resetArmed = true;
      resetBtn.textContent = 'Confirm reset';
      resetBtn.className = 'pb-btn pb-btn-danger';
      say(RESET_WARNING);
      if (typeof setTimeout === 'function') setTimeout(() => { if (resetArmed) disarmReset(); }, 10000);
      return;
    }
    disarmReset();
    resetBtn.disabled = true;
    try {
      const r = await api('/estate/reset', { json: {} });
      const n = (r.changes_withdrawn || []).length, b = (r.blocks_removed || []).length;
      say('Estate reset: every server is unpatched, ' + n + ' open change' + (n === 1 ? '' : 's') + ' withdrawn, '
        + b + ' firewall block' + (b === 1 ? '' : 's') + ' cleared.');
    } catch (e) { say(e.message, true); }
    resetBtn.disabled = false;
    load();
  });
  boot();
  // The refresh redraws every card, so it waits while an approver writes a decision note.
  const writing = () => armed.size > 0 || [...document.querySelectorAll('.pb-note input')].some((i) => i.value || i === document.activeElement);
  setInterval(() => { if (!document.hidden && !$('board').hidden && !writing()) load(); }, 8000);
})();
