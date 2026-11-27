// cred-spray GitHub Pages — Cyclorama Dawn v2.1.0 interactive console & output inspector.
// LX 263 Dark default; LX 512 Light opt-in toggle with radial View Transition and dual-key storage sync.
(function () {
  'use strict';

  var root = document.documentElement;
  var reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  var $$ = function (sel, ctx) { return [].slice.call((ctx || document).querySelectorAll(sel)); };

  // ---- HTML escaping ----
  function esc(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // ---- Non-blocking popover="manual" toast (focus-aware dismissal + ariaNotify) ----
  var toastEl = document.getElementById('rfs-toast');
  var toastMsgEl = document.getElementById('rfs-toast-msg');
  var toastTimer = null;
  var toastTrigger = null;

  function closeToast() {
    if (!toastEl) return;
    clearTimeout(toastTimer);
    try {
      if (typeof toastEl.hidePopover === 'function' && toastEl.matches(':popover-open')) {
        toastEl.hidePopover();
      } else {
        toastEl.classList.remove(':popover-open');
        toastEl.hidden = true;
      }
    } catch (e) {
      toastEl.classList.remove(':popover-open');
      toastEl.hidden = true;
    }
  }

  function scheduleToastDismiss() {
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      if (toastEl && toastEl.contains(document.activeElement)) return;
      closeToast();
    }, 2600);
  }

  function showToast(msg, kind, trigger) {
    if (!toastEl || !toastMsgEl) return;
    toastTrigger = trigger || document.activeElement;
    var tag = kind === 'fail' ? '[x]' : kind === 'warn' ? '[!]' : '[ok]';
    var cls = kind === 'fail' ? 'is-fail' : kind === 'warn' ? 'is-warn' : 'is-ok';
    toastEl.className = 'rfs-toast ' + cls;
    toastMsgEl.innerHTML = '<span class="k">' + tag + '</span> ' + esc(msg);
    try {
      if (typeof toastEl.showPopover === 'function') {
        if (toastEl.matches(':popover-open')) toastEl.hidePopover();
        toastEl.showPopover();
      } else {
        toastEl.hidden = false;
        toastEl.classList.add(':popover-open');
      }
    } catch (e) {
      toastEl.hidden = false;
      toastEl.classList.add(':popover-open');
    }
    if (typeof navigator.ariaNotify === 'function') {
      try { navigator.ariaNotify(tag + ' ' + msg, { priority: 'normal' }); } catch (e) {}
    }
    scheduleToastDismiss();
  }

  if (toastEl) {
    toastEl.addEventListener('focusin', function () { clearTimeout(toastTimer); });
    toastEl.addEventListener('focusout', function () { scheduleToastDismiss(); });
    var closeBtn = toastEl.querySelector('.rfs-toast-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', function () {
        closeToast();
        if (toastTrigger && typeof toastTrigger.focus === 'function') {
          toastTrigger.focus();
        }
      });
    }
  }

  // ---- Theme: LX 263 Dark default; LX 512 Light opt-in; rfs-theme + color-scheme sync ----
  var themeBtn = document.getElementById('theme');

  function isLight() { return root.dataset.theme === 'light'; }

  function readStoredTheme() {
    try {
      return localStorage.getItem('rfs-theme') || localStorage.getItem('color-scheme');
    } catch (e) {
      return null;
    }
  }

  function syncThemeMeta() {
    var light = isLight();
    var tc = document.querySelector('meta[name="theme-color"]');
    if (tc) tc.content = light ? '#F5F7F9' : '#050507';
    var cs = document.querySelector('meta[name="color-scheme"]');
    if (cs) cs.content = light ? 'light' : 'dark';
    if (themeBtn) {
      themeBtn.setAttribute('aria-pressed', String(light));
      themeBtn.setAttribute('aria-label', light ? 'Switch to LX 263 dark theme' : 'Switch to LX 512 light theme');
    }
  }

  function applyTheme(next) {
    if (next === 'light' || next === 'dayshift') root.dataset.theme = 'light';
    else delete root.dataset.theme;
    syncThemeMeta();
  }

  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var next = isLight() ? 'dark' : 'light';
      var commit = function () {
        applyTheme(next);
        try {
          localStorage.setItem('rfs-theme', next);
          localStorage.setItem('color-scheme', next);
        } catch (e) {}
      };
      if (!document.startViewTransition || reducedMotion.matches) {
        commit();
        return;
      }
      var rect = themeBtn.getBoundingClientRect();
      var x = rect.left + rect.width / 2;
      var y = rect.top + rect.height / 2;
      var end = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
      var transition = document.startViewTransition(commit);
      var animated = transition.ready.then(function () {
        root.animate(
          { clipPath: ['circle(0px at ' + x + 'px ' + y + 'px)', 'circle(' + end + 'px at ' + x + 'px ' + y + 'px)'] },
          { duration: 520, easing: 'cubic-bezier(0.22, 0.61, 0.36, 1)', pseudoElement: '::view-transition-new(root)' }
        );
      });
      Promise.allSettled([animated, transition.updateCallbackDone, transition.finished]);
    });
  }

  window.addEventListener('storage', function (ev) {
    if (ev.key === 'rfs-theme' || ev.key === 'color-scheme' || ev.key === null) {
      applyTheme(ev.newValue);
    }
  });

  var storedTheme = readStoredTheme();
  if (storedTheme) applyTheme(storedTheme);
  else syncThemeMeta();

  // ---- Native <input type="checkbox" switch> feature-detected fallback ----
  if (!('switch' in HTMLInputElement.prototype)) {
    $$('input[type="checkbox"][switch]').forEach(function (input) {
      input.setAttribute('role', 'switch');
      input.setAttribute('data-switch-fallback', '');
    });
  }

  // ---- Protocol & Lab Fixture Data (verified against cred_spray/core/models.py & output.py) ----
  var PROTOCOLS = {
    smb:      { service: 'smb',      host: 'dc01.lab',  port: 445,  label: 'SMB' },
    ldap:     { service: 'ldap',     host: 'dc01.lab',  port: 389,  label: 'LDAP' },
    winrm:    { service: 'winrm',    host: 'srv02.lab', port: 5985, label: 'WinRM' },
    ssh:      { service: 'ssh',      host: 'app01.lab', port: 22,   label: 'SSH' },
    kerberos: { service: 'kerberos', host: 'dc01.lab',  port: 88,   label: 'Kerberos' },
    http:     { service: 'http',     host: 'web01.lab', port: 80,   label: 'HTTP' },
    rdp:      { service: 'rdp',      host: 'wks04.lab', port: 3389, label: 'RDP' }
  };

  var LAB_CREDS = [
    { username: 'alice',      kind: 'password', secret: 'LabPassword123' },
    { username: 'bob',        kind: 'password', secret: 'Spring2026#' },
    { username: 'svc_backup', kind: 'nthash',   secret: '0123456789abcdef0123456789abcdef' }
  ];

  var SAMPLE_RESULTS = [
    {
      service: 'smb', host: 'dc01.lab', port: 445,
      username: 'alice', kind: 'password', secret: 'LabPassword123',
      status: 'SUCCESS', message: 'authentication succeeded', attempted: true,
      proof: 'shares: SYSVOL, NETLOGON', verification_error: null
    },
    {
      service: 'smb', host: 'dc01.lab', port: 445,
      username: 'bob', kind: 'password', secret: 'Spring2026#',
      status: 'LOCKED', message: 'STATUS_ACCOUNT_LOCKED_OUT', attempted: true,
      proof: null, verification_error: null
    },
    {
      service: 'ldap', host: 'dc01.lab', port: 389,
      username: 'bob', kind: 'nthash', secret: '0123456789abcdef0123456789abcdef',
      status: 'SKIPPED', message: 'account lockout or revocation was already reported on this host', attempted: false,
      proof: null, verification_error: null
    },
    {
      service: 'winrm', host: 'srv02.lab', port: 5985,
      username: 'svc_backup', kind: 'nthash', secret: '0123456789abcdef0123456789abcdef',
      status: 'ERROR', message: 'WinRM native backend does not support NT hashes; use --nxc or evil-winrm', attempted: true,
      proof: null, verification_error: null
    },
    {
      service: 'ssh', host: 'app01.lab', port: 22,
      username: 'deploy', kind: 'password', secret: 'LabPassword123',
      status: 'FAILURE', message: 'authentication rejected', attempted: true,
      proof: null, verification_error: null
    },
    {
      service: 'kerberos', host: 'dc01.lab', port: 88,
      username: 'alice', kind: 'password', secret: 'LabPassword123',
      status: 'SUCCESS', message: 'authentication succeeded', attempted: true,
      proof: 'TGT issued for LAB.LOCAL', verification_error: null
    },
    {
      service: 'rdp', host: 'wks04.lab', port: 3389,
      username: 'alice', kind: 'password', secret: 'LabPassword123',
      status: 'TIMEOUT', message: 'connection timed out', attempted: true,
      proof: null, verification_error: null
    },
    {
      service: 'http', host: 'web01.lab', port: 80,
      username: 'admin', kind: 'password', secret: 'LabPassword123',
      status: 'OPEN', message: 'service does not require authentication', attempted: true,
      proof: null, verification_error: null
    }
  ];

  var ALL_STATUSES = ['SUCCESS', 'FAILURE', 'ERROR', 'TIMEOUT', 'SKIPPED', 'LOCKED', 'OPEN'];

  // ---- State ----
  var state = {
    protocols: ['smb', 'ldap'],
    dryRun: true,
    maskCreds: true,
    maxAttempts: true,
    delay: true,
    statusFilter: 'ALL'
  };

  // ---- DOM refs ----
  var protoChips = $$('.proto-chip');
  var optDryRun = document.getElementById('opt-dry-run');
  var optMaskCreds = document.getElementById('opt-mask-creds');
  var optMaxAttempts = document.getElementById('opt-max-attempts');
  var optDelay = document.getElementById('opt-delay');
  var protoCountEl = document.getElementById('proto-count');
  var budgetBox = document.getElementById('budget-box');
  var budgetLabel = document.getElementById('budget-label');
  var budgetBadge = document.getElementById('budget-badge');
  var budgetBar = document.getElementById('budget-bar');
  var budgetNote = document.getElementById('budget-note');
  var cliPreview = document.getElementById('cli-preview');
  var cliModeLabel = document.getElementById('cli-mode-label');
  var maskIndicator = document.getElementById('mask-indicator');
  var jsonPreview = document.getElementById('json-preview');
  var jsonMeta = document.getElementById('json-meta');
  var planPreview = document.getElementById('plan-preview');
  var planStatusBadge = document.getElementById('plan-status-badge');
  var planMeta = document.getElementById('plan-meta');
  var matrixRows = $$('#matrix-body tr');
  var secretCells = $$('.secret-cell');
  var statusChips = $$('.status-chip');

  function formatJsonHighlighted(obj) {
    var raw = JSON.stringify(obj, null, 2);
    return esc(raw).replace(
      /(&quot;(?:\\.|[^&]|&(?!quot;))*&quot;)(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)/g,
      function (match, str, colon, boolVal, numVal) {
        if (str) {
          if (colon) return '<span class="rfs-tok-kw">' + str + '</span>' + colon;
          return '<span class="rfs-tok-str">' + str + '</span>';
        }
        if (boolVal) return '<span class="rfs-tok-fn">' + boolVal + '</span>';
        if (numVal) return '<span class="rfs-tok-num">' + numVal + '</span>';
        return match;
      }
    );
  }

  function buildCliParts() {
    var parts = [{ cls: 'rfs-tok-fn', text: 'cred-spray' }];
    state.protocols.forEach(function (key) {
      var p = PROTOCOLS[key];
      parts.push({ cls: 'rfs-tok-kw', text: '-t' });
      parts.push({ cls: 'rfs-tok-str', text: p.host + ':' + p.port + ':' + p.service });
    });
    parts.push({ cls: 'rfs-tok-kw', text: '-C' });
    parts.push({ cls: 'rfs-tok-str', text: 'credentials.txt' });
    parts.push({ cls: 'rfs-tok-kw', text: '--no-scan' });
    if (state.dryRun) {
      parts.push({ cls: 'rfs-tok-kw', text: '--dry-run' });
    } else {
      parts.push({ cls: 'rfs-tok-kw', text: '--fail-limit' });
      parts.push({ cls: 'rfs-tok-num', text: '3' });
    }
    if (state.maxAttempts) {
      parts.push({ cls: 'rfs-tok-kw', text: '--max-attempts' });
      parts.push({ cls: 'rfs-tok-num', text: '10' });
    }
    if (state.delay) {
      parts.push({ cls: 'rfs-tok-kw', text: '--delay' });
      parts.push({ cls: 'rfs-tok-num', text: '2' });
    }
    if (state.maskCreds) {
      parts.push({ cls: 'rfs-tok-kw', text: '--mask-creds' });
    }
    parts.push({ cls: 'rfs-tok-kw', text: '-o' });
    parts.push({ cls: 'rfs-tok-str', text: state.dryRun ? 'plan.json' : 'results.json' });
    return parts;
  }

  function renderCli(planned, overCap) {
    var parts = buildCliParts();
    cliPreview.innerHTML = parts.map(function (tok) {
      return '<span class="' + tok.cls + '">' + esc(tok.text) + '</span>';
    }).join(' ');
    if (overCap) {
      cliModeLabel.textContent = 'OVER CAP · REFUSED';
    } else if (state.dryRun) {
      cliModeLabel.textContent = 'DRY-RUN PLAN';
    } else {
      cliModeLabel.textContent = 'BOUNDED RUN';
    }
  }

  function renderBudget(endpoints, planned, overCap) {
    var cap = 10;
    protoCountEl.textContent = endpoints + ' selected · ' + planned + ' planned';
    budgetBox.classList.toggle('is-over', overCap);
    if (state.maxAttempts) {
      budgetLabel.textContent = 'Attempt budget: ' + planned + ' / ' + cap + ' planned';
      budgetBar.max = cap;
      budgetBar.value = Math.min(planned, cap);
      if (overCap) {
        budgetBadge.className = 'rfs-badge b-fail';
        budgetBadge.innerHTML = '<span class="k">[x]</span> EXCEEDS CAP';
      } else {
        budgetBadge.className = 'rfs-badge b-ok';
        budgetBadge.innerHTML = '<span class="k">[ok]</span> WITHIN CAP';
      }
    } else {
      budgetLabel.textContent = 'Attempt budget: ' + planned + ' planned (no --max-attempts cap)';
      budgetBar.max = Math.max(planned, 21);
      budgetBar.value = planned;
      budgetBadge.className = 'rfs-badge b-warn';
      budgetBadge.innerHTML = '<span class="k">[!]</span> UNBOUNDED';
    }
    var delayDesc = state.delay ? '2s delay between creds per endpoint' : '0s delay (sequential per endpoint)';
    if (overCap) {
      budgetNote.textContent = 'Plan contains ' + planned + ' attempts, above --max-attempts 10. cred-spray refuses execution before opening any socket.';
    } else {
      budgetNote.textContent = endpoints + ' concurrent endpoint(s) · 3 sequential credentials per endpoint · ' + delayDesc + '. Does not read domain lockout policy.';
    }
  }

  function renderMatrix() {
    var selectedSet = {};
    state.protocols.forEach(function (p) { selectedSet[p] = true; });
    secretCells.forEach(function (cell) {
      cell.textContent = state.maskCreds ? '***' : cell.dataset.raw;
      cell.classList.toggle('is-masked', state.maskCreds);
    });
    matrixRows.forEach(function (row) {
      var protoMatch = !!selectedSet[row.dataset.proto];
      row.classList.toggle('is-proto-match', protoMatch);
      var statusMatch = state.statusFilter === 'ALL' || row.dataset.status === state.statusFilter;
      row.hidden = !statusMatch;
    });
    maskIndicator.className = 'inspector-mask-state rfs-badge ' + (state.maskCreds ? 'b-steel' : 'b-warn');
    maskIndicator.innerHTML = state.maskCreds
      ? '<span class="k">[i]</span> MASKED ***'
      : '<span class="k">[!]</span> UNMASKED';
  }

  function renderJson() {
    var selectedSet = {};
    state.protocols.forEach(function (p) { selectedSet[p] = true; });
    var matched = SAMPLE_RESULTS.filter(function (row) { return !!selectedSet[row.service]; });
    var counts = {};
    ALL_STATUSES.forEach(function (st) { counts[st] = 0; });
    var attempted = 0;
    var skipped = 0;

    var records = matched.map(function (row) {
      counts[row.status] = (counts[row.status] || 0) + 1;
      if (row.attempted) attempted += 1;
      else skipped += 1;
      var secretVal = state.maskCreds ? '***' : row.secret;
      return {
        service: row.service,
        host: row.host,
        port: row.port,
        username: row.username,
        secret_type: row.kind,
        password: row.kind === 'password' ? secretVal : null,
        nthash: row.kind === 'nthash' ? secretVal : null,
        status: row.status,
        message: row.message,
        attempted: row.attempted,
        proof: row.proof,
        verification_error: row.verification_error
      };
    });

    var payload = {
      schema_version: 1,
      tool: { name: 'cred-spray', version: '1.0.0' },
      dry_run: false,
      summary: {
        total: records.length,
        attempted: attempted,
        skipped: skipped,
        counts: counts,
        elapsed_seconds: state.delay ? +(records.length * 1.42).toFixed(2) : 0.64
      },
      valid_credentials: records.filter(function (r) { return r.status === 'SUCCESS'; }),
      all_results: records
    };

    jsonMeta.textContent = 'v1 · ' + (state.maskCreds ? 'masked' : 'unmasked') + ' · ' + state.protocols.length + ' svc';
    jsonPreview.innerHTML = formatJsonHighlighted(payload);
  }

  function renderPlan(endpoints, planned, overCap) {
    var cmdText = buildCliParts().map(function (tok) { return tok.text; }).join(' ');
    var lines = [];
    lines.push('<span class="rfs-tok-fn">$</span> ' + esc(cmdText));
    lines.push('<span class="rfs-tok-kw">[i] cred-spray 1.0.0 — authorized credential testing only</span>');

    if (overCap) {
      planStatusBadge.className = 'rfs-badge b-fail';
      planStatusBadge.innerHTML = '<span class="k">[x]</span> PLAN REFUSED';
      planMeta.textContent = 'exit 1 · 0 network sockets';
      lines.push('<span class="rfs-tok-del">[x] Error: plan contains ' + planned + ' attempts, above --max-attempts 10; narrow the scope or inspect it with --dry-run</span>');
      planPreview.innerHTML = lines.join('\n');
      return;
    }

    planStatusBadge.className = state.dryRun ? 'rfs-badge b-ok' : 'rfs-badge b-warn';
    planStatusBadge.innerHTML = state.dryRun
      ? '<span class="k">[i]</span> DRY-RUN OUTPUT'
      : '<span class="k">[!]</span> DRY-RUN PREVIEW';
    planMeta.textContent = state.dryRun ? '0 network sockets' : '--dry-run off (previewing plan)';

    lines.push('<span class="rfs-tok-kw">[i] DRY RUN — no network connections will be made</span>');
    lines.push('<span class="rfs-tok-com"> #  Service   Target          Username    Type      Secret</span>');

    var rowNum = 0;
    state.protocols.forEach(function (key) {
      var p = PROTOCOLS[key];
      var target = p.host + ':' + p.port;
      LAB_CREDS.forEach(function (cred) {
        rowNum += 1;
        var secretDisp = state.maskCreds
          ? '***'
          : (cred.kind === 'nthash' ? cred.secret.slice(0, 12) + '...' : cred.secret);
        var line =
          String(rowNum).padStart(2, ' ') + '  ' +
          p.service.padEnd(9, ' ') + ' ' +
          target.padEnd(15, ' ') + ' ' +
          cred.username.padEnd(11, ' ') + ' ' +
          cred.kind.padEnd(9, ' ') + ' ' +
          secretDisp;
        lines.push(esc(line));
      });
    });

    lines.push('<span class="rfs-tok-kw">[i] ' + endpoints + ' endpoint(s), ' + LAB_CREDS.length + ' credential(s), ' + planned + ' attempt(s)</span>');
    lines.push('<span class="rfs-tok-num">[ok] Dry-run plan written to plan.json</span>');
    planPreview.innerHTML = lines.join('\n');
  }

  function updateConsole() {
    var endpoints = state.protocols.length;
    var planned = endpoints * LAB_CREDS.length;
    var overCap = state.maxAttempts && planned > 10;
    renderBudget(endpoints, planned, overCap);
    renderCli(planned, overCap);
    renderMatrix();
    renderJson();
    renderPlan(endpoints, planned, overCap);
  }

  // ---- Protocol chip interactions (keep at least 1 selected) ----
  protoChips.forEach(function (chip) {
    chip.addEventListener('click', function () {
      var proto = chip.dataset.proto;
      var idx = state.protocols.indexOf(proto);
      if (idx >= 0) {
        if (state.protocols.length === 1) {
          showToast('Keep at least one protocol endpoint selected.', 'warn', chip);
          return;
        }
        state.protocols.splice(idx, 1);
        chip.setAttribute('aria-pressed', 'false');
        chip.querySelector('.k').textContent = '[ ]';
      } else {
        state.protocols.push(proto);
        chip.setAttribute('aria-pressed', 'true');
        chip.querySelector('.k').textContent = '[+]';
      }
      updateConsole();
    });
  });

  // ---- Safety guard switches ----
  if (optDryRun) optDryRun.addEventListener('change', function () { state.dryRun = optDryRun.checked; updateConsole(); });
  if (optMaskCreds) optMaskCreds.addEventListener('change', function () { state.maskCreds = optMaskCreds.checked; updateConsole(); });
  if (optMaxAttempts) optMaxAttempts.addEventListener('change', function () { state.maxAttempts = optMaxAttempts.checked; updateConsole(); });
  if (optDelay) optDelay.addEventListener('change', function () { state.delay = optDelay.checked; updateConsole(); });

  // ---- Outcome Matrix status filter chips ----
  statusChips.forEach(function (chip) {
    chip.addEventListener('click', function () {
      state.statusFilter = chip.dataset.status;
      statusChips.forEach(function (c) {
        c.setAttribute('aria-pressed', String(c === chip));
      });
      renderMatrix();
    });
  });

  // ---- Accessible Tabs (focusgroup="tablist nomemory" + roving-tabindex fallback + beforematch) ----
  var tablist = document.querySelector('.inspector-tabs');
  var tabs = tablist ? $$('[role="tab"]', tablist) : [];
  var panels = tabs.map(function (tab) {
    return document.querySelector('[role="tabpanel"][aria-labelledby="' + tab.id + '"]');
  });
  var hasFocusgroup = Object.hasOwn && Object.hasOwn(HTMLElement.prototype, 'focusGroup');
  if (!hasFocusgroup) {
    tabs.forEach(function (tab, i) {
      if (i > 0) tab.setAttribute('tabindex', '-1');
    });
  }

  function selectTab(nextTab, moveFocus) {
    tabs.forEach(function (tab, i) {
      var active = tab === nextTab;
      tab.setAttribute('aria-selected', String(active));
      if (active) {
        tab.setAttribute('focusgroupstart', '');
        tab.removeAttribute('tabindex');
      } else {
        tab.removeAttribute('focusgroupstart');
        if (!hasFocusgroup) tab.setAttribute('tabindex', '-1');
      }
      var panel = panels[i];
      if (panel) {
        if (active) {
          panel.hidden = false;
          panel.setAttribute('tabindex', '0');
        } else {
          panel.hidden = 'until-found';
          panel.removeAttribute('tabindex');
        }
      }
    });
    if (moveFocus) nextTab.focus();
    if (typeof nextTab.scrollIntoView === 'function') {
      try {
        nextTab.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
      } catch (e) {
        nextTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
    }
  }

  tabs.forEach(function (tab, index) {
    tab.addEventListener('click', function () {
      selectTab(tab, false);
    });
    tab.addEventListener('focus', function () {
      if (tab.getAttribute('aria-selected') !== 'true') {
        selectTab(tab, false);
      }
    });
    tab.addEventListener('keydown', function (ev) {
      var nextIdx = null;
      if (ev.key === 'Home') nextIdx = 0;
      else if (ev.key === 'End') nextIdx = tabs.length - 1;
      else if (!hasFocusgroup && ev.key === 'ArrowRight') nextIdx = (index + 1) % tabs.length;
      else if (!hasFocusgroup && ev.key === 'ArrowLeft') nextIdx = (index - 1 + tabs.length) % tabs.length;
      if (nextIdx !== null) {
        ev.preventDefault();
        selectTab(tabs[nextIdx], true);
      }
    });
    var panel = panels[index];
    if (panel) {
      panel.addEventListener('beforematch', function () {
        selectTab(tab, false);
      });
    }
  });

  // ---- Protocol & Backend Capability Table Filter ----
  var tableFilterChips = $$('.table-filter-chip');
  var protoTableRows = $$('#proto-table tbody tr');
  var tableCountEl = document.getElementById('table-count');

  tableFilterChips.forEach(function (chip) {
    chip.addEventListener('click', function () {
      var filter = chip.dataset.filter;
      tableFilterChips.forEach(function (c) {
        c.setAttribute('aria-pressed', String(c === chip));
      });
      var shown = 0;
      protoTableRows.forEach(function (row) {
        var match =
          filter === 'all' ||
          (filter === 'python' && row.dataset.cat === 'python') ||
          (filter === 'external' && row.dataset.cat === 'external') ||
          (filter === 'nthash' && row.dataset.nthash === 'yes') ||
          (filter === 'nxc' && row.dataset.nxc === 'yes') ||
          (filter === 'open' && row.dataset.open === 'yes');
        row.hidden = !match;
        if (match) shown += 1;
      });
      if (tableCountEl) {
        tableCountEl.textContent = 'Showing ' + shown + ' of ' + protoTableRows.length + ' modules';
      }
    });
  });

  // ---- Copy buttons (dynamic target text + #rfs-toast feedback) ----
  $$('[data-copy-target]').forEach(function (btn) {
    var span = btn.querySelector('span');
    var defaultLabel = span ? span.textContent : btn.textContent;
    btn.addEventListener('click', function () {
      var target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      var text = target.textContent.trim();
      var done = function (ok) {
        if (span) span.textContent = ok ? '[ok] Copied' : 'Select text';
        else btn.textContent = ok ? '[ok] Copied' : 'Select text';
        showToast(ok ? 'Copied to clipboard.' : 'Clipboard access blocked; select text manually.', ok ? 'ok' : 'fail', btn);
        clearTimeout(btn._t);
        btn._t = setTimeout(function () {
          if (span) span.textContent = defaultLabel;
          else btn.textContent = defaultLabel;
        }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
      } else {
        done(false);
      }
    });
  });

  // Initial render
  updateConsole();
})();
