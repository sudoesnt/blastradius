const state = {
  digest: null,
  presets: [],
  profile: null,
  hours: 168,
  viewMode: 'tldr', // 'tldr' | 'detailed'
  verdictFilter: 'ATTENTION', // the page opens on Act Now + Watch
  openedLow: new Set(),
  showAllWatch: false,
  showAllMachine: false,
  showDealt: false,
  bucketFilter: 'ALL',
  search: '',
  expandedIds: new Set(),
  openFindings: new Set(),
  checkedActions: {},
  pollTimer: null,
  agents: [],
  agentId: null,
  handoffs: [],
  handoffNotes: {},
  fixNotes: {},
  shownPrompts: {},
  playbooks: [],
  staticPrompts: {},
  handoffTimer: null
};

const els = {
  rolePresetSelect: document.getElementById('rolePresetSelect'),
  roleTitleInput: document.getElementById('roleTitleInput'),
  roleStackInput: document.getElementById('roleStackInput'),
  applyRoleBtn: document.getElementById('applyRoleBtn'),
  briefingTitle: document.getElementById('briefingTitle'),
  briefingEyebrow: document.getElementById('briefingEyebrow'),
  roleSummary: document.getElementById('roleSummary'),
  briefingMeta: document.getElementById('briefingMeta'),
  digestNotice: document.getElementById('digestNotice'),
  demoBanner: document.getElementById('demoBanner'),
  demoSnapshotDate: document.getElementById('demoSnapshotDate'),
  executiveSummary: document.getElementById('executiveSummary'),
  kpiAttention: document.getElementById('kpiAttention'),
  kpiAll: document.getElementById('kpiAll'),
  kpiActNow: document.getElementById('kpiActNow'),
  kpiWatch: document.getElementById('kpiWatch'),
  kpiCustomer: document.getElementById('kpiCustomer'),
  kpiBriefLabel: document.getElementById('kpiBriefLabel'),
  kpiNA: document.getElementById('kpiNA'),
  kpiKev: document.getElementById('kpiKev'),
  kpiHeadline: document.getElementById('kpiHeadline'),
  bucketChips: document.getElementById('bucketChips'),
  incidentList: document.getElementById('incidentList'),
  lockdownList: document.getElementById('lockdownList'),
  checklistProgress: document.getElementById('checklistProgress'),
  rootCauseBars: document.getElementById('rootCauseBars'),
  rootCauseTotal: document.getElementById('rootCauseTotal'),
  ransomTotal: document.getElementById('ransomTotal'),
  ransomGroups: document.getElementById('ransomGroups'),
  ransomRecent: document.getElementById('ransomRecent'),
  searchInput: document.getElementById('searchInput'),
  agentSelect: document.getElementById('agentSelect'),
  agentPick: document.getElementById('agentPick'),
  checkupList: document.getElementById('checkupList'),
  engineSelect: document.getElementById('engineSelect'),
  refreshBtn: document.getElementById('refreshBtn'),
  exportBtn: document.getElementById('exportBtn'),
  configBtn: document.getElementById('configBtn'),
  jobBanner: document.getElementById('jobBanner'),
  jobLogText: document.getElementById('jobLogText'),
  drawerBackdrop: document.getElementById('drawerBackdrop'),
  configDrawer: document.getElementById('configDrawer'),
  closeDrawerBtn: document.getElementById('closeDrawerBtn'),
  sourceHealthTable: document.getElementById('sourceHealthTable'),
  profileEditor: document.getElementById('profileEditor'),
  saveProfileBtn: document.getElementById('saveProfileBtn'),
  profileSaveStatus: document.getElementById('profileSaveStatus')
};

function esc(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Links come from feeds. Only http(s) may become an href.
function safeHref(u) {
  return /^https?:\/\//i.test(String(u || '')) ? String(u) : '#';
}

const BASIS = {
  DISCLOSED: { label: 'stated by source', cls: 'basis-disclosed', tip: 'The source text states this cause. The supporting quote was checked against it.' },
  INFERRED: { label: 'inferred', cls: 'basis-inferred', tip: 'The sources do not state the cause. This is the model reasoning from the pattern.' },
  UNKNOWN: { label: 'not disclosed', cls: 'basis-unknown', tip: 'The cause is not public.' }
};

const COVERAGE = {
  full: { dot: 'dot-ok', label: 'full window' },
  partial: { dot: 'dot-warn', label: 'partial' },
  stale: { dot: 'dot-err', label: 'stale feed' },
  empty: { dot: 'dot-err', label: 'no items' },
  error: { dot: 'dot-err', label: 'error' },
  unconfigured: { dot: 'dot-off', label: 'not configured' },
  disabled: { dot: 'dot-off', label: 'disabled' }
};

function fmtRelative(iso) {
  if (!iso) return '';
  const diffMin = Math.round((Date.now() - Date.parse(iso)) / 60000);
  if (diffMin < 60) return `${Math.max(1, diffMin)}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  return `${Math.round(diffHr / 24)}d ago`;
}

function briefLabel() {
  return state.digest?.briefLabel || state.profile?.briefLabel || 'Industry Brief';
}

function verdictMeta(v) {
  switch (v) {
    case 'ACT_NOW': return { label: 'ACT NOW', cls: 'badge-red' };
    case 'WATCH_HARDEN': return { label: 'WATCH', cls: 'badge-amber' };
    case 'CUSTOMER_BRIEF': return { label: briefLabel().toUpperCase(), cls: 'badge-cyan' };
    case 'UNANALYZED': return { label: 'NOT ANALYSED', cls: 'badge-muted' };
    default: return { label: 'SKIP', cls: 'badge-muted' };
  }
}

const PRIOR_ERA = {
  FRONT_PAGE: { onCard: true, label: '2021 headline', cls: 'badge-era-front', tip: 'Adjusted for breach inflation: in 2021, before breaches were weekly news, this would have led the news for days. A judgement.' },
  NOTABLE: { label: 'Bigger in 2021', cls: 'badge-era-notable', tip: 'Adjusted for breach inflation: in 2021 this would have been widely talked about in security circles. A judgement.' }
};

function severityBadge(s) {
  if (s === 'CRITICAL') return 'badge-red';
  if (s === 'HIGH') return 'badge-amber';
  if (s === 'MEDIUM') return 'badge-cyan';
  return 'badge-muted';
}

function actionKey(incidentId, text) {
  return `${incidentId}::${text.slice(0, 64)}`;
}

// Static demo mode: the same dashboard served as plain files with a pre-built snapshot (no server, read-only).
// The build step marks the page with data-static; everything the server would answer comes from snapshot/ files,
// and checklist ticks are kept in this browser only.
const STATIC = Boolean(document.documentElement?.dataset?.static);
const STATIC_FILES = { '/api/presets': 'snapshot/presets.json', '/api/profile': 'snapshot/profile.json', '/api/playbooks': 'snapshot/playbooks.json' };
const LOCAL_STATE_KEY = 'blastradius-demo-state';

function readLocalState() {
  try { return JSON.parse(localStorage.getItem(LOCAL_STATE_KEY)) || { checkedActions: {} }; } catch { return { checkedActions: {} }; }
}

async function fetchStatic(url, opts) {
  if (url === '/api/state') {
    const current = readLocalState();
    if (opts?.method === 'POST') {
      Object.assign(current.checkedActions, JSON.parse(opts.body).checkedActions || {});
      try { localStorage.setItem(LOCAL_STATE_KEY, JSON.stringify(current)); } catch { /* private browsing: ticks last for this page view */ }
    }
    return current;
  }
  const digest = url.match(/^\/api\/digest\?hours=(\d+)$/);
  const file = digest ? `snapshot/digest-${digest[1]}h.json` : STATIC_FILES[url];
  if (!file) throw new Error('Not available in the read-only demo.');
  const res = await fetch(file);
  if (!res.ok) throw new Error(digest ? 'This demo does not include a snapshot for that window.' : `HTTP ${res.status}`);
  return res.json();
}

async function fetchJson(url, opts) {
  if (STATIC) return fetchStatic(url, opts);
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function loadPresetsAndProfile() {
  try {
    const [{ presets }, profile] = await Promise.all([
      fetchJson('/api/presets'),
      fetchJson('/api/profile')
    ]);
    state.presets = presets || [];
    state.profile = profile;

    const options = [
      ...state.presets.map((p) => `<option value="${esc(p.id)}">${esc(p.roleTitle)}</option>`),
      `<option value="custom">Custom role...</option>`
    ];
    els.rolePresetSelect.innerHTML = options.join('');

    const matched = state.presets.find((p) => p.id === profile.roleId);
    els.rolePresetSelect.value = matched ? matched.id : 'custom';
    els.roleTitleInput.value = profile.roleTitle || profile.role || '';
    els.roleStackInput.value = profile.stackContext || '';
  } catch (err) {
    console.error('Failed loading presets/profile:', err);
  }
}

async function loadState() {
  try {
    const s = await fetchJson('/api/state');
    state.checkedActions = s.checkedActions || {};
  } catch {
    state.checkedActions = {};
  }
}

async function toggleAction(key, checked) {
  state.checkedActions[key] = checked;
  renderLockdownChecklist();
  renderIncidents();
  try {
    await fetchJson('/api/state', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ checkedActions: { [key]: checked } })
    });
  } catch (err) {
    console.error('Failed saving checklist state:', err);
  }
}

async function loadDigest(hours = state.hours) {
  state.hours = hours;
  try {
    const digest = await fetchJson(`/api/digest?hours=${hours}`);
    state.digest = digest;
    syncWindowPills();
    renderAll();
  } catch (err) {
    // No digest for this window: say so and stay on the window the user picked. Never show another window's data.
    state.digest = null;
    syncWindowPills();
    const label = hours === 168 ? '7-day' : `${hours}h`;
    els.briefingTitle.textContent = `No ${label} digest yet`;
    els.briefingEyebrow.textContent = 'Your digest';
    els.executiveSummary.textContent = err.message;
    els.briefingMeta.innerHTML = '';
    els.digestNotice.classList.add('hidden');
    for (const el of [els.kpiAttention, els.kpiAll, els.kpiActNow, els.kpiWatch, els.kpiCustomer, els.kpiNA, els.kpiKev, els.kpiHeadline]) el.textContent = '—';
    els.bucketChips.innerHTML = '';
    els.lockdownList.innerHTML = '';
    els.checklistProgress.textContent = '';
    els.rootCauseBars.innerHTML = '';
    els.rootCauseTotal.textContent = '';
    els.incidentList.innerHTML = STATIC
      ? `<div class="empty-state">No ${esc(label)} snapshot in this demo. Pick another window.</div>`
      : `<div class="empty-state">Click <strong>Refresh Digest</strong> to build the ${esc(label)} digest.</div>`;
  }
}

function syncWindowPills() {
  document.querySelectorAll('.pill[data-hours]').forEach((btn) => {
    btn.classList.toggle('active', Number(btn.dataset.hours) === Number(state.hours));
  });
}

function renderAll() {
  const d = state.digest;
  if (!d) return;

  const windowLabel = d.hours === 168 ? 'Last 7 Days' : `Last ${d.hours}h`;
  const roleName = d.roleTitle || 'Security Pro';
  els.briefingEyebrow.textContent = `${windowLabel} · for ${roleName}`;
  els.roleSummary.textContent = roleName;
  els.executiveSummary.textContent = d.executiveSummary || '';

  const st = d.stats;
  els.briefingMeta.innerHTML = [
    `<span class="meta-chip">${esc(fmtRelative(d.generatedAt))}</span>`,
    `<span class="meta-chip">engine: ${esc(d.analysisEngine)}</span>`,
    `<span class="meta-chip" title="Sources whose feed reaches back to the start of this window">${Number(st.sourcesFullCoverage)}/${Number(st.sourcesEnabled)} sources cover full window</span>`,
    `<span class="meta-chip">${Number(st.rawItemsKept)} items → ${Number(st.clustersTotal)} incidents</span>`,
    `<span class="meta-chip" title="How the root cause is known">cause: ${Number(st.disclosed)} stated · ${Number(st.inferred)} inferred · ${Number(st.unknownCause)} not disclosed</span>`,
    st.newSinceLast ? `<span class="meta-chip chip-new">${Number(st.newSinceLast)} new since last run</span>` : '',
    d.inventory ? `<span class="meta-chip" title="Package manifests scanned on this machine">inventory: ${Number(d.inventory.packages)} packages${d.inventory.complete === false ? ' (scan incomplete)' : ''}</span>` : ''
  ].join('');

  // Anything that limits how far this digest can be trusted is said up front, not buried in a drawer.
  const notices = [];
  if (st.unanalyzed) notices.push(`${Number(st.unanalyzed)} of ${Number(st.clustersTotal)} incidents were not analysed${d.fallbackReason ? ` (${d.fallbackReason})` : ''}. They are listed with sources only.`);
  else if (d.fallbackReason) notices.push(d.fallbackReason);
  if (d.inventory && d.inventory.complete === false) notices.push(`Your inventory scan was incomplete (${(d.inventory.problems || []).join('; ') || 'reason not recorded'}). Matches are still shown, but a package that was not found is not treated as absent.`);
  const gaps = (d.sourceHealth || []).filter((s) => ['partial', 'stale', 'empty', 'error'].includes(s.coverage));
  if (gaps.length) notices.push(`${gaps.length} source${gaps.length === 1 ? '' : 's'} did not cover the whole window (${gaps.slice(0, 4).map((s) => s.name).join(', ')}${gaps.length > 4 ? ', …' : ''}). Open Sources for details.`);
  els.digestNotice.classList.toggle('hidden', !notices.length);
  els.digestNotice.innerHTML = notices.map((n) => `<div>${esc(n)}</div>`).join('');

  els.kpiBriefLabel.textContent = briefLabel();
  updateCounts();

  renderBucketChips();
  renderIncidents();
  renderLockdownChecklist();
  renderRootCauseBars();
  renderRansomware();
  renderSourceHealth();
}

function renderBucketChips() {
  const buckets = state.digest?.rootCauseBreakdown || [];
  const chips = [
    `<button class="chip ${state.bucketFilter === 'ALL' ? 'active' : ''}" data-bucket="ALL">All Root Causes</button>`,
    ...buckets.map(
      (b) => `<button class="chip ${state.bucketFilter === b.bucket ? 'active' : ''}" data-bucket="${esc(b.bucket)}">${esc(b.bucket)} (${b.count})</button>`
    )
  ];
  els.bucketChips.innerHTML = chips.join('');
  els.bucketChips.querySelectorAll('.chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.bucketFilter = btn.dataset.bucket;
      renderBucketChips();
      renderIncidents();
    });
  });
}

// What needs you comes first: Act Now is the critical tier and Watch is the high tier. The page opens on those two.
// Customer Brief, Skip and anything not analysed are tucked away, one click from view, never gone.
const isPriority = (inc) => inc.verdict === 'ACT_NOW' || inc.verdict === 'WATCH_HARDEN';

// The newest finished check for an incident or checkup, if there is one.
function latestCheckFor(incidentId) {
  return state.handoffs.find((h) => h.incidentId === incidentId && h.kind !== 'fix' && h.receipt);
}

const MAX_PICKS = 3;
const skipKey = (incidentId) => `skip::${incidentId}`;
const actionsOf = (inc) => (inc.lockItDown || []).filter((a) => a && !/^(none|no personal action|n\/a)\.?$/i.test(a.trim()));

// How a story left the queue, if it has: every manual check ticked, set aside as not applying, or (for Watch) its
// agent check has come back. Nothing is removed; these fold into a short list at the bottom and can be reopened.
function dealtWith(inc) {
  if (state.checkedActions[skipKey(inc.id)]) return 'skipped';
  const acts = actionsOf(inc);
  if (acts.length && acts.every((a) => state.checkedActions[actionKey(inc.id, a)])) return 'done';
  if (inc.verdict === 'WATCH_HARDEN' && latestCheckFor(inc.id)) return 'checked';
  return '';
}
const DEALT = {
  done: { label: 'Done', cls: 'badge-green' },
  checked: { label: 'Checked', cls: 'badge-green' },
  skipped: { label: 'Not for me', cls: 'badge-muted' }
};

// What the page opens on. Act Now is always shown in full. Watch is cut down to the few checks worth running:
// stories that the same reviewed check already covers are folded under the first one, and a story whose check has
// come back steps aside. Nothing is dropped; the rest is one click away, with a count.
function focusPlan() {
  const all = state.digest?.incidents || [];
  const dealt = all.filter(isPriority).map((inc) => ({ inc, how: dealtWith(inc) })).filter((x) => x.how);
  const isDealt = new Set(dealt.map((x) => x.inc));
  const act = all.filter((i) => i.verdict === 'ACT_NOW' && !isDealt.has(i));
  const fresh = all.filter((i) => i.verdict === 'WATCH_HARDEN' && !isDealt.has(i));

  const picks = [];
  const covered = new Set(act.flatMap((i) => i.playbooks || []));
  for (const inc of fresh) {
    if (picks.length >= MAX_PICKS) break;
    const books = inc.playbooks || [];
    if (!books.length || books.every((b) => covered.has(b))) continue;
    picks.push(inc);
    books.forEach((b) => covered.add(b));
  }
  // Fewer distinct checks than slots: fill with the next stories in rank order.
  for (const inc of fresh) {
    if (picks.length >= MAX_PICKS) break;
    if (!picks.includes(inc) && !(inc.playbooks || []).some((b) => covered.has(b))) picks.push(inc);
  }

  // Each remaining story is credited to the first shown card whose check covers it.
  const shown = [...act, ...picks];
  const covers = new Map(shown.map((i) => [i.id, []]));
  const rest = fresh.filter((i) => !picks.includes(i));
  let coveredCount = 0;
  for (const inc of rest) {
    const owner = shown.find((s) => (s.playbooks || []).some((b) => (inc.playbooks || []).includes(b)));
    if (owner) { covers.get(owner.id).push(inc); coveredCount++; }
  }
  return { act, picks, rest, covers, coveredCount, dealt };
}

function headlineFor(plan) {
  const things = (n) => `${n} thing${n === 1 ? '' : 's'}`;
  const left = machineItems().open.length + openTurns().filter((x) => !x.done).length;
  if (plan.act.length) return `${things(plan.act.length)} need${plan.act.length === 1 ? 's' : ''} you today`;
  if (plan.picks.length) return `Nothing urgent. ${plan.picks.length === 1 ? 'One check is' : `${plan.picks.length} checks are`} worth running.`;
  if (left) return `Nothing urgent. ${things(left)} left to finish on your machine.`;
  if (plan.dealt.length) return 'You are through the list.';
  return 'Nothing needs you right now.';
}

function getFilteredIncidents() {
  return filterIncidents(state.verdictFilter);
}

// The incidents a given tile would show, with the cause filter and search applied.
function filterIncidents(verdictFilter) {
  const all = state.digest?.incidents || [];
  const q = state.search.trim().toLowerCase();
  // Where briefs are listed, the ones that would once have been headlines come first: with dozens of talking points,
  // those are the ones worth reading. The digest's own order is kept within each level.
  const eraFirst = ['CUSTOMER_BRIEF', 'HEADLINE_ONLY', 'ALL'].includes(verdictFilter);
  const eraRank = (inc) => (inc.priorEra === 'FRONT_PAGE' ? 0 : inc.priorEra === 'NOTABLE' ? 1 : 2);
  const verdictRank = (inc) => (verdictFilter === 'ALL' && isPriority(inc) ? 0 : 1);
  const matched = all.filter((inc) => {
    if (verdictFilter === 'KEV_ONLY' && !inc.isKev) return false;
    if (verdictFilter === 'HEADLINE_ONLY' && inc.priorEra !== 'FRONT_PAGE') return false;
    // A search from the default view looks everywhere: hiding a match because it is only a brief would make search lie.
    if (verdictFilter === 'ATTENTION' && !q && !isPriority(inc)) return false;
    if (!['ALL', 'KEV_ONLY', 'HEADLINE_ONLY', 'ATTENTION'].includes(verdictFilter) && inc.verdict !== verdictFilter) return false;
    if (state.bucketFilter !== 'ALL' && inc.rootCauseBucket !== state.bucketFilter) return false;
    if (q) {
      const hay = [
        inc.title,
        inc.rootCauseBucket,
        inc.attackSurface,
        inc.tldrRootCause,
        inc.realisticRootCause,
        inc.couldThisHappenToMe,
        inc.howItCouldHitYou,
        inc.roleAngle,
        inc.customerAngle,
        ...(inc.cves || []),
        ...(inc.lockItDown || []),
        ...(inc.sources || []).map((s) => s.name)
      ].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  if (!eraFirst) return matched;
  // In the full list, what needs you still comes before any brief, however large the story.
  return matched
    .map((inc, i) => ({ inc, i }))
    .sort((a, b) => verdictRank(a.inc) - verdictRank(b.inc) || (verdictRank(a.inc) ? eraRank(a.inc) - eraRank(b.inc) : 0) || a.i - b.i)
    .map((x) => x.inc);
}

function updateCounts() {
  const all = state.digest?.incidents || [];
  const n = (v) => all.filter((i) => i.verdict === v).length;
  els.kpiAttention.textContent = all.filter(isPriority).length;
  els.kpiAll.textContent = all.length;
  els.kpiActNow.textContent = n('ACT_NOW');
  els.kpiWatch.textContent = n('WATCH_HARDEN');
  els.kpiCustomer.textContent = n('CUSTOMER_BRIEF');
  els.kpiNA.textContent = n('NOT_APPLICABLE');
  els.kpiKev.textContent = all.filter((i) => i.isKev).length;
  els.kpiHeadline.textContent = all.filter((i) => i.priorEra === 'FRONT_PAGE').length;
}

// Switch tile, from a tile click or from the "show everything" bar.
function setVerdictFilter(verdict) {
  state.verdictFilter = verdict;
  document.querySelectorAll('.kpi[data-verdict]').forEach((k) => k.classList.toggle('active-filter', k.dataset.verdict === verdict));
  renderIncidents();
}

// What the default view is holding back, as a button that brings it in.
function tuckedBarHtml() {
  if (state.verdictFilter !== 'ATTENTION' || state.search.trim()) return '';
  const hidden = filterIncidents('ALL').filter((i) => !isPriority(i));
  if (!hidden.length) return '';
  const count = (v) => hidden.filter((i) => i.verdict === v).length;
  const headlines = hidden.filter((i) => i.verdict === 'CUSTOMER_BRIEF' && i.priorEra === 'FRONT_PAGE').length;
  const parts = [
    count('CUSTOMER_BRIEF') ? `${count('CUSTOMER_BRIEF')} ${briefLabel().toLowerCase()}${headlines ? ` (${headlines} would have been a 2021 headline)` : ''}` : '',
    count('NOT_APPLICABLE') ? `${count('NOT_APPLICABLE')} skip` : '',
    count('UNANALYZED') ? `${count('UNANALYZED')} not analysed` : ''
  ].filter(Boolean).join(' · ');
  return `<button class="tucked-bar" data-show-verdict="ALL">
      <span><strong>${hidden.length} more</strong> tucked away: ${esc(parts)}</span>
      <span class="tucked-go">Show everything</span>
    </button>`;
}

function wireScopeButtons() {
  for (const root of [els.incidentList, els.lockdownList]) {
    root.querySelectorAll('[data-show-verdict]').forEach((btn) => {
      btn.addEventListener('click', () => setVerdictFilter(btn.dataset.showVerdict));
    });
  }
  els.incidentList.querySelectorAll('[data-open-low]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.openedLow.add(btn.dataset.openLow);
      renderIncidents();
    });
  });
}

// In the full list, a brief or skip item is one line until opened, so it never competes with what needs you.
function compactCardHtml(inc, vm) {
  return `
      <article class="incident-card incident-compact verdict-${esc(inc.verdict)}" data-id="${esc(inc.id)}">
        <div class="compact-row">
          <div class="badges">
            <span class="badge ${vm.cls}">${esc(vm.label)}</span>
            ${inc.isKev ? '<span class="badge badge-violet">KEV</span>' : ''}
            ${PRIOR_ERA[inc.priorEra]?.onCard ? `<span class="badge ${PRIOR_ERA[inc.priorEra].cls}" title="${esc(inc.priorEraWhy || PRIOR_ERA[inc.priorEra].tip)}">${esc(PRIOR_ERA[inc.priorEra].label)}</span>` : ''}
          </div>
          <span class="compact-title">${esc(inc.title)}</span>
          <button class="expand-btn" data-open-low="${esc(inc.id)}">Open</button>
        </div>
      </article>`;
}

function renderIncidents() {
  renderCheckups();
  const plan = focusPlan();
  els.briefingTitle.textContent = headlineFor(plan);
  const list = getFilteredIncidents();
  const focus = state.verdictFilter === 'ATTENTION' && !state.search.trim() && state.bucketFilter === 'ALL';
  if (!list.length) {
    const nothing = state.verdictFilter === 'ATTENTION' && !state.search.trim()
      ? 'Nothing needs you right now. No Act Now or Watch items match.'
      : 'No incidents match the current filter.';
    els.incidentList.innerHTML = `${focus ? machinePanelHtml() : ''}<div class="empty-state">${nothing}</div>${tuckedBarHtml()}`;
    wireScopeButtons();
    wireCopyButtons(els.incidentList);
    wireRemediationActions(els.incidentList);
    wireActionBoxes(els.incidentList);
    return;
  }

  // The opening view is a short sequence, not a list: what to start with, what is left over on this machine, then
  // the next couple of checks. Every other view lists what its filter matched.
  let seq = list.map((inc) => ({ inc }));
  if (focus) {
    const label = (text) => ({ html: `<div class="focus-label">${esc(text)}</div>` });
    const card = (inc, lead) => ({ inc, lead, covers: plan.covers.get(inc.id) || [] });
    const lead = plan.act.length ? plan.act : plan.picks.slice(0, 1);
    const next = plan.act.length ? plan.picks : plan.picks.slice(1);
    const more = plan.rest.length;
    const moreParts = plan.coveredCount ? `${plan.coveredCount} covered by the check${lead.length + next.length === 1 ? '' : 's'} above` : '';
    const tally = Object.keys(DEALT).map((how) => {
      const n = plan.dealt.filter((x) => x.how === how).length;
      return n ? `${n} ${DEALT[how].label.toLowerCase()}` : '';
    }).filter(Boolean).join(' · ');
    seq = [
      ...(lead.length ? [label(plan.act.length ? 'Act now' : 'Start here')] : []),
      ...lead.map((inc) => card(inc, true)),
      { html: machinePanelHtml() },
      ...(next.length ? [label(plan.act.length ? 'Worth a look after that' : 'Then these')] : []),
      ...next.map((inc) => card(inc, false)),
      ...(more ? [{ html: `<button class="tucked-bar" data-toggle-watch>
          <span><strong>${more} more to watch</strong>${moreParts ? `: ${esc(moreParts)}` : ''}</span>
          <span class="tucked-go">${state.showAllWatch ? 'Show fewer' : 'Show them'}</span>
        </button>` }] : []),
      ...(state.showAllWatch ? plan.rest.map((inc) => card(inc, false)) : []),
      ...(plan.dealt.length && !lead.length && !next.length && !more ? [{ html: '<div class="empty-state">You are through the list. Everything you dealt with is kept below.</div>' }] : []),
      ...(plan.dealt.length ? [{ html: `<button class="tucked-bar dealt-bar" data-toggle-dealt>
          <span><strong>${plan.dealt.length} dealt with</strong>: ${esc(tally)}</span>
          <span class="tucked-go">${state.showDealt ? 'Hide' : 'Show'}</span>
        </button>` }] : []),
      ...(state.showDealt ? plan.dealt.map(({ inc, how }) => ({ inc, how, folded: !state.openedLow.has(inc.id) })) : [])
    ];
  }

  // Compact rows only where the two kinds are mixed: the full list and search results.
  const mixed = state.verdictFilter === 'ALL' || state.verdictFilter === 'KEV_ONLY' || (state.verdictFilter === 'ATTENTION' && state.search.trim());
  els.incidentList.innerHTML = seq.map((entry) => {
    if (entry.html !== undefined) return entry.html;
    const { inc } = entry;
    const coversHtml = entry.covers?.length
      ? `<p class="covers-note" title="${esc(entry.covers.map((c) => c.title).join('\n'))}">The same check also covers ${entry.covers.length} similar stor${entry.covers.length === 1 ? 'y' : 'ies'} from this week.</p>`
      : '';
    const vm = verdictMeta(inc.verdict);
    const how = isPriority(inc) ? dealtWith(inc) : '';
    if (entry.folded) {
      return `
      <article class="incident-card incident-compact incident-dealt verdict-${esc(inc.verdict)}" data-id="${esc(inc.id)}">
        <div class="compact-row">
          <div class="badges"><span class="badge ${DEALT[how].cls}">${esc(DEALT[how].label)}</span></div>
          <span class="compact-title">${esc(inc.title)}</span>
          ${how === 'skipped' ? `<button class="expand-btn" data-keep-key="${esc(skipKey(inc.id))}" data-keep-val="0">Bring back</button>` : ''}
          <button class="expand-btn" data-open-low="${esc(inc.id)}">Open</button>
        </div>
      </article>`;
    }
    const dealtBadge = how ? `<span class="badge ${DEALT[how].cls}">${esc(DEALT[how].label)}</span>` : '';
    const skipBtn = !isPriority(inc) ? ''
      : how === 'skipped' ? `<button class="expand-btn" data-keep-key="${esc(skipKey(inc.id))}" data-keep-val="0" title="Put this back in your list.">Bring back</button>`
      : how ? ''
      : `<button class="expand-btn skip-btn" data-keep-key="${esc(skipKey(inc.id))}" data-keep-val="1" title="Set this aside. It folds into Dealt with at the bottom, where you can bring it back.">Doesn't apply to me</button>`;
    if (mixed && !isPriority(inc) && inc.verdict !== 'UNANALYZED' && !state.openedLow.has(inc.id)) return compactCardHtml(inc, vm);
    const expanded = state.viewMode === 'detailed' || state.expandedIds.has(inc.id);
    const cveBadges = (inc.cves || []).slice(0, 2).map((c) => `<span class="badge badge-muted">${esc(c)}</span>`).join('');
    const kevBadge = inc.isKev ? `<span class="badge badge-violet">KEV${inc.kevRansomware ? ' · RW' : ''}</span>` : '';
    const happenedLine = inc.tldrRootCause || (inc.realisticRootCause || '').split(/(?<=[.!?])\s+/)[0] || '';
    const actions = actionsOf(inc);

    const inlineActionsHtml = (inc.verdict === 'ACT_NOW' || inc.verdict === 'WATCH_HARDEN') && actions.length
      ? `<div class="tldr-row">
           <span class="tldr-k">Do</span>
           <div class="inline-do">
             ${actions.map((act) => {
               const k = actionKey(inc.id, act);
               const checked = Boolean(state.checkedActions[k]);
               return `<label class="action-item ${checked ? 'checked' : ''}">
                 <input type="checkbox" data-action-key="${esc(k)}" ${checked ? 'checked' : ''} />
                 <span>${esc(act)}</span>
               </label>`;
             }).join('')}
           </div>
         </div>`
      : '';

    const handoffHtml = (inc.verdict === 'ACT_NOW' || inc.verdict === 'WATCH_HARDEN') ? renderHandoffRow(inc) : '';

    const sourcesHtml = (inc.sources || []).map((s) => `
      <a class="source-link" href="${esc(safeHref(s.url))}" target="_blank" rel="noopener noreferrer">
        <span class="mono-dim">T${Number(s.tier)}</span>
        <span>${esc(s.name)}</span>
      </a>`).join('');

    const angleText = inc.roleAngle || inc.customerAngle || '';
    // A judgement about how this would have landed before breaches were weekly news. Routine stories say nothing.
    const era = PRIOR_ERA[inc.priorEra];
    // Only the top level earns a badge on the card: a mark on a third of the page would stop meaning anything.
    const eraBadge = era?.onCard ? `<span class="badge ${era.cls}" title="${esc(`${era.tip}${inc.priorEraWhy ? ` ${inc.priorEraWhy}` : ''}`)}">${esc(era.label)}</span>` : '';
    const newBadge = inc.isNew ? `<span class="badge badge-green">NEW</span>` : '';
    const srcCount = `${Number(inc.corroborationCount)} independent source${inc.corroborationCount === 1 ? '' : 's'}`;

    // Not analysed: show what we have (headline and sources) and nothing we do not.
    if (inc.verdict === 'UNANALYZED') {
      return `
      <article class="incident-card verdict-UNANALYZED" data-id="${esc(inc.id)}">
        <div class="inc-top">
          <div class="badges"><span class="badge ${vm.cls}">${esc(vm.label)}</span>${kevBadge}${cveBadges}${newBadge}</div>
          <span class="mono-dim">${esc(srcCount)} · ${esc(fmtRelative(inc.latestAt))}</span>
        </div>
        <h3 class="inc-title">${esc(inc.title)}</h3>
        <div class="sources-row">${sourcesHtml}</div>
      </article>`;
    }

    const basis = BASIS[inc.rootCauseBasis] || BASIS.INFERRED;
    const inv = inc.inventory?.checked
      ? `<div class="tldr-row">
           <span class="tldr-k">Inventory</span>
           <span class="${inc.inventory.matches.length ? 'inv-hit' : 'inv-miss'}">${inc.inventory.matches.length
             ? `Found on this machine: ${esc(inc.inventory.matches.join(', '))}`
             : inc.inventory.conclusive === false
               ? `Not found in the part of ${esc(inc.inventory.basis || 'your inventory')} that was scanned. The scan was incomplete, so this does not rule it out.`
               : `Not found in ${esc(inc.inventory.basis || 'your inventory')}`}</span>
         </div>`
      : '';

    return `
      <article class="incident-card verdict-${esc(inc.verdict)}${entry.lead ? ' incident-lead' : ''}" data-id="${esc(inc.id)}">
        <div class="inc-top">
          <div class="badges">
            ${dealtBadge}
            <span class="badge ${vm.cls}">${esc(vm.label)}</span>
            <span class="badge ${severityBadge(inc.severity)}">${esc(inc.severity)}</span>
            ${kevBadge}
            ${eraBadge}
            <span class="badge badge-muted">${esc(inc.rootCauseBucket)}</span>
            ${cveBadges}
            ${newBadge}
          </div>
          <span class="mono-dim">${esc(srcCount)} · ${esc(fmtRelative(inc.latestAt))}</span>
        </div>

        <h3 class="inc-title">${esc(inc.title)}</h3>
        ${renderNeedBlock(inc)}

        <div class="tldr-lines">
          <div class="tldr-row">
            <span class="tldr-k">Happened</span>
            <span class="tldr-happened">${esc(happenedLine)} <span class="basis ${basis.cls}" title="${esc(basis.tip)}">${esc(basis.label)}</span></span>
          </div>
          <div class="tldr-row tldr-row-me">
            <span class="tldr-k">Hit me?</span>
            <span class="tldr-me">${esc(inc.couldThisHappenToMe)}</span>
          </div>
          ${inv}
          ${inlineActionsHtml}
          ${handoffHtml}
        </div>
        ${coversHtml}

        <div class="inc-meta-row">
          <span><strong>Surface:</strong> ${esc(inc.attackSurface)}</span>
          <span class="meta-actions">${skipBtn}
          <button class="expand-btn" data-toggle-id="${esc(inc.id)}">${expanded ? 'Less ▲' : 'Details & Sources ▾'}</button></span>
        </div>

        <div class="inc-details ${expanded ? '' : 'hidden'}">
          ${inc.evidenceQuote ? `
          <div class="detail-block">
            <h4>What the source says</h4>
            <p class="evidence-quote">“${esc(inc.evidenceQuote)}”</p>
          </div>` : ''}
          ${(inc.validationNotes || []).length ? `
          <div class="detail-block">
            <h4>Automatic corrections</h4>
            <p>${esc(inc.validationNotes.join('; '))}</p>
          </div>` : ''}
          ${inc.realisticRootCause && inc.realisticRootCause !== happenedLine ? `
          <div class="detail-block">
            <h4>Full Root Cause</h4>
            <p>${esc(inc.realisticRootCause)}</p>
          </div>` : ''}
          ${era && inc.priorEraWhy ? `
          <div class="detail-block">
            <h4>Breach inflation: ${esc(era.label.toLowerCase())}</h4>
            <p>${esc(inc.priorEraWhy)} <span class="mono-dim">A judgement, not something the sources say.</span></p>
          </div>` : ''}
          ${inc.howItCouldHitYou ? `
          <div class="detail-block">
            <h4>Exposure Path</h4>
            <p>${esc(inc.howItCouldHitYou)}</p>
          </div>` : ''}
          ${angleText ? `
          <div class="detail-block">
            <h4>${esc(briefLabel())} Angle</h4>
            <p>${esc(angleText)}</p>
          </div>` : ''}
          <div class="detail-block">
            <h4>Primary Sources (${inc.corroborationCount})</h4>
            <div class="sources-row">${sourcesHtml}</div>
          </div>
        </div>
      </article>`;
  }).join('') + tuckedBarHtml();
  wireScopeButtons();
  els.incidentList.querySelectorAll('[data-toggle-dealt]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.showDealt = !state.showDealt;
      renderIncidents();
    });
  });
  els.incidentList.querySelectorAll('[data-toggle-watch]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.showAllWatch = !state.showAllWatch;
      renderIncidents();
    });
  });

  els.incidentList.querySelectorAll('[data-toggle-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.toggleId;
      const card = btn.closest('.incident-card');
      const details = card.querySelector('.inc-details');
      const isHidden = details.classList.toggle('hidden');
      if (isHidden) {
        state.expandedIds.delete(id);
        btn.textContent = 'Details & Sources ▾';
      } else {
        state.expandedIds.add(id);
        btn.textContent = 'Less ▲';
      }
    });
  });

  wireCopyButtons(els.incidentList);
  wireRemediationActions(els.incidentList);
  els.incidentList.querySelectorAll('[data-handoff]').forEach((btn) => {
    btn.addEventListener('click', () => handOff(btn.dataset.handoff, btn.dataset.launch === '1'));
  });
  els.incidentList.querySelectorAll('[data-handoff-show]').forEach((btn) => {
    btn.addEventListener('click', () => staticHandOff(btn.dataset.handoffShow, true));
  });

  wireActionBoxes(els.incidentList);
}

function wireActionBoxes(root) {
  root.querySelectorAll('input[data-action-key]').forEach((cb) => {
    cb.addEventListener('change', (e) => toggleAction(cb.dataset.actionKey, e.target.checked));
  });
}

// The side checklist follows the opening view: the manual checks for the stories in front of you, not for every
// Watch item in the window.
function renderLockdownChecklist() {
  const plan = focusPlan();
  const inFocus = new Set([...plan.act, ...plan.picks].map((i) => i.id));
  const items = (state.digest?.topLockdownChecklist || []).filter((item) => inFocus.has(item.incidentId));
  if (!items.length) {
    els.checklistProgress.textContent = '';
    els.lockdownList.innerHTML = `<div class="mono-dim">Nothing to tick off by hand right now.</div>`;
    return;
  }

  let done = 0;
  const html = items.map((item) => {
    const k = actionKey(item.incidentId, item.action);
    const checked = Boolean(state.checkedActions[k]);
    if (checked) done++;
    return `
      <label class="lockdown-row ${checked ? 'checked' : ''}">
        <input type="checkbox" data-action-key="${esc(k)}" ${checked ? 'checked' : ''} />
        <div>
          <div class="lockdown-text">${esc(item.action)}</div>
          <span class="lockdown-src">${item.verdict === 'ACT_NOW' ? '🔴' : '🟠'} ${esc(item.incidentTitle.slice(0, 68))}</span>
        </div>
      </label>`;
  }).join('');

  els.checklistProgress.textContent = `${done}/${items.length} done`;
  els.lockdownList.innerHTML = html;
  wireActionBoxes(els.lockdownList);
}

function renderRootCauseBars() {
  const rows = state.digest?.rootCauseBreakdown || [];
  const max = Math.max(1, ...rows.map((r) => r.count));
  const total = rows.reduce((a, b) => a + b.count, 0);
  els.rootCauseTotal.textContent = `${total} total`;

  els.rootCauseBars.innerHTML = rows.map((r) => `
    <div class="bar-row">
      <div class="bar-labels">
        <span>${esc(r.bucket)}</span>
        <span class="mono-dim">${r.count}</span>
      </div>
      <div class="bar-track">
        <div class="bar-fill" style="width:${Math.round((r.count / max) * 100)}%"></div>
      </div>
    </div>`).join('');
}

function renderRansomware() {
  const rw = state.digest?.ransomware;
  if (!rw) return;
  els.ransomTotal.textContent = `${rw.totalVictims || 0}${rw.capped ? '+' : ''} victims`;
  els.ransomTotal.title = rw.capped ? 'The feed only returns the most recent posts, so this window is not fully counted yet.' : '';
  els.ransomGroups.innerHTML = (rw.topGroups || []).slice(0, 8)
    .map((g) => `<span class="badge badge-muted">${esc(g.group)} · ${g.count}</span>`)
    .join('');

  els.ransomRecent.innerHTML = (rw.recent || []).slice(0, 12).map((v) => `
    <div class="ransom-item">
      <div>
        <strong>${esc(v.victim)}</strong>
        <div class="mono-dim">${esc(v.sector)} · ${esc(v.country)}</div>
      </div>
      <span class="badge badge-red">${esc(v.group)}</span>
    </div>`).join('');
}

function renderSourceHealth() {
  const sources = state.digest?.sourceHealth || [];
  els.sourceHealthTable.innerHTML = sources.map((s) => {
    const cov = COVERAGE[s.coverage] || COVERAGE.error;
    const counts = s.status === 'ok' ? `${Number(s.inStoreWindowCount ?? s.keptCount)} in window` : '';
    return `
      <div class="source-row">
        <div>
          <span class="dot ${cov.dot}"></span>
          <strong>${esc(s.name)}</strong>
          <span class="mono-dim"> · T${Number(s.tier)} · ${esc(s.category)}</span>
          ${s.coverageNote ? `<div class="source-note">${esc(s.coverageNote)}</div>` : ''}
        </div>
        <span class="mono-dim">${esc(cov.label)}${counts ? ` · ${esc(counts)}` : ''}</span>
      </div>`;
  }).join('');
}

function getSelectedRolePayload() {
  const presetId = els.rolePresetSelect.value;
  const preset = state.presets.find((p) => p.id === presetId);
  return {
    roleId: presetId,
    roleTitle: els.roleTitleInput.value.trim() || preset?.roleTitle || 'Cybersecurity Professional',
    stackContext: els.roleStackInput.value.trim(),
    briefLabel: preset?.briefLabel || 'Industry Brief'
  };
}

async function triggerRefresh() {
  els.refreshBtn.disabled = true;
  els.applyRoleBtn.disabled = true;
  els.jobBanner.classList.remove('hidden');
  const rolePayload = getSelectedRolePayload();
  els.jobLogText.textContent = `Refreshing ${state.hours}h digest for "${rolePayload.roleTitle}"...`;

  try {
    await fetchJson('/api/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        hours: state.hours,
        engine: els.engineSelect.value,
        ...rolePayload
      })
    });
    pollRefreshStatus();
  } catch (err) {
    els.jobLogText.textContent = `Refresh error: ${err.message}`;
    els.refreshBtn.disabled = false;
    els.applyRoleBtn.disabled = false;
  }
}

function pollRefreshStatus() {
  if (state.pollTimer) clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    try {
      const { activeJob } = await fetchJson('/api/status');
      if (!activeJob) return;
      const lastLog = activeJob.logs?.[activeJob.logs.length - 1] || 'Working...';
      els.jobLogText.textContent = lastLog;
      if (!activeJob.running) {
        clearInterval(state.pollTimer);
        state.pollTimer = null;
        els.refreshBtn.disabled = false;
        els.applyRoleBtn.disabled = false;
        if (!activeJob.error) {
          await loadPresetsAndProfile();
          await loadDigest(state.hours);
          setTimeout(() => els.jobBanner.classList.add('hidden'), 1500);
        }
      }
    } catch {
      clearInterval(state.pollTimer);
      els.refreshBtn.disabled = false;
      els.applyRoleBtn.disabled = false;
    }
  }, 1500);
}

async function openDrawer() {
  els.drawerBackdrop.classList.remove('hidden');
  els.configDrawer.classList.remove('hidden');
  try {
    const profile = await fetchJson('/api/profile');
    els.profileEditor.value = JSON.stringify(profile, null, 2);
  } catch (err) {
    els.profileEditor.value = `// Failed to load profile: ${err.message}`;
  }
}

function closeDrawer() {
  els.drawerBackdrop.classList.add('hidden');
  els.configDrawer.classList.add('hidden');
}

// ---------- Hand an incident to your own agent ----------
//
// The button asks the local server to write a prompt built from a reviewed playbook and, where the chosen agent has
// a command-line tool on this machine, to open it in a visible terminal. The agent writes a small receipt file when
// it is done; the dashboard shows it here and ticks the incident's boxes if the check came back clean or fixed.

const APPLIED_RECEIPTS_KEY = 'blastradius-applied-receipts';

function currentAgent() {
  return state.agents.find((a) => a.id === state.agentId) || state.agents[0] || null;
}

// Text from a receipt, escaped, with browser pages and web links made easy to spot. Web links become real links;
// browser-internal pages (chrome://..., about:...) cannot be linked from a web page, so they are shown as code.
function richText(text) {
  const raw = String(text ?? '');
  const re = /\b(https?:\/\/[^\s<>()"]+[^\s<>()".,;:]|(?:chrome|edge|brave|about):[\w\-./#?=]+)/gi;
  let out = '';
  let last = 0;
  for (const m of raw.matchAll(re)) {
    out += esc(raw.slice(last, m.index));
    const hit = m[0];
    out += /^https?:/i.test(hit)
      ? `<a href="${esc(hit)}" target="_blank" rel="noopener noreferrer">${esc(hit)}</a>`
      : `<code class="where-chip">${esc(hit)}</code>`;
    last = m.index + hit.length;
  }
  return out + esc(raw.slice(last));
}

const turnKey = (handoffId, i) => `turn::${handoffId}::${i}`;
const keepKey = (handoffId, i) => `keep::${handoffId}::${i}`;
const findingKey = (handoffId, i) => `${handoffId}::${i}`;

const receiptTurns = (h) => h.receipt.yourTurn.map((t, i) => ({ t, key: turnKey(h.id, i), done: Boolean(state.checkedActions[turnKey(h.id, i)]) }));

// Everything a check left for the person: its own steps, plus the steps left by the newest fix of each finding.
// A fix that ends with "now switch this off in Settings" is still the person's to finish, so it must not get lost.
function allTurns(h) {
  const fromFixes = h.receipt.attention.flatMap((_a, i) => {
    const fix = fixHandoffsFor(h.id, i).find((x) => x.receipt);
    return fix ? receiptTurns(fix) : [];
  });
  return [...receiptTurns(h), ...fromFixes];
}

// The newest finished check for each incident or checkup. A finding about this machine stays true after its story
// has left the digest window, so these are not limited to the incidents on screen.
function latestChecks() {
  const seen = new Set();
  return state.handoffs.filter((h) => {
    if (h.kind === 'fix' || !h.receipt || seen.has(h.incidentId)) return false;
    seen.add(h.incidentId);
    return true;
  });
}

function checkTitle(h) {
  const inc = (state.digest?.incidents || []).find((i) => i.id === h.incidentId);
  const book = state.playbooks.find((p) => checkupId(p.id) === h.incidentId);
  return inc?.title || (book ? `Checkup: ${book.title}` : '') || h.incidentTitle || 'an earlier check';
}

// Steps the agent left for the person, across every finished check.
function openTurns() {
  return latestChecks().flatMap((h) => allTurns(h).map((x) => ({ key: x.key, turn: x.t, from: checkTitle(h), done: x.done })));
}

// Findings across every finished check, split by whether they still need the person.
function machineItems() {
  const items = latestChecks().flatMap((h) => h.receipt.attention.map((a, i) => ({ h, a, i, st: findingStatus(h.id, i) })));
  const order = { turn: 0, open: 1, fixing: 2 };
  return {
    open: items.filter((x) => x.st.kind in order).sort((x, y) => order[x.st.kind] - order[y.st.kind]),
    fixed: items.filter((x) => x.st.kind === 'fixed').length,
    kept: items.filter((x) => x.st.kind === 'kept').length
  };
}

// What checks have turned up on this machine, gathered in one place near the top. These are easy to miss when they
// sit at the bottom of the card for whichever story happened to prompt the check.
function machinePanelHtml() {
  const { open, fixed, kept } = machineItems();
  const turns = openTurns().filter((x) => !x.done);
  if (!open.length && !turns.length) return '';
  const total = open.length + turns.length;
  // A long backlog is shown a few at a time, so the list reads as something to start on rather than a wall.
  const CAP = 4;
  const hidden = state.showAllMachine ? 0 : Math.max(0, turns.length - CAP) + Math.max(0, open.length - CAP);
  const someTurns = state.showAllMachine ? turns : turns.slice(0, CAP);
  const someOpen = state.showAllMachine ? open : open.slice(0, CAP);
  const tally = [fixed ? `${fixed} fixed so far` : '', kept ? `${kept} kept as is` : ''].filter(Boolean).join(' · ');
  return `<section class="machine-panel">
      <div class="machine-h">
        <h3>Found on your machine</h3>
        <span class="machine-count">${total} to finish</span>
      </div>
      <p class="machine-sub">Weak spots your agent found on this machine while it was checking. They are not tied to one news story, and they are yours to close: fix each one, or keep it on purpose.</p>
      ${turns.length ? `<div class="machine-turns">
        <div class="machine-part">Only you can do ${turns.length === 1 ? 'this' : 'these'}</div>
        ${someTurns.map((x) => `${renderTurn(x.key, x.turn, false)}<span class="lockdown-src">${esc(x.from.slice(0, 90))}</span>`).join('')}
      </div>` : ''}
      ${open.length ? `<div class="machine-findings">
        ${turns.length ? '<div class="machine-part">Fix or keep</div>' : ''}
        ${someOpen.map(({ h, a, i, st }) => renderFinding(h, a, i, st, checkTitle(h))).join('')}
      </div>` : ''}
      ${hidden || (state.showAllMachine && total > CAP) ? `<button class="machine-more" data-toggle-machine>${hidden ? `Show ${hidden} more` : 'Show fewer'}</button>` : ''}
      ${tally ? `<div class="machine-foot">${esc(tally)}</div>` : ''}
    </section>`;
}

function openButton(open) {
  if (!open) return '';
  if (/^https?:\/\//i.test(open)) return `<a class="turn-open" href="${esc(safeHref(open))}" target="_blank" rel="noopener noreferrer">Open page</a>`;
  return `<button class="turn-open" data-copy="${esc(open)}" title="Browsers do not allow links to this kind of page. Copy it and paste it into the address bar.">Copy ${esc(open)}</button>`;
}

function settingButton(s) {
  if (!s) return '';
  if (s.canOpen && !STATIC) {
    return `<button class="turn-open turn-open-os" data-open-setting="${esc(s.id)}" title="${esc(s.text || s.label)}">Open ${esc(s.label)}</button>`;
  }
  return `<span class="setting-chip" title="Open this menu on ${esc(s.osLabel || 'that machine')}">${esc(s.osLabel || 'Settings')}: ${esc(s.text || s.label)}</span>`;
}

function openTargetsHtml({ opens = [], settings = [], openText = '' } = {}) {
  const parts = [
    ...opens.map(openButton),
    ...settings.map(settingButton),
    ...(openText ? [`<span class="setting-chip">${esc(openText)}</span>`] : [])
  ].filter(Boolean);
  return parts.length ? `<div class="turn-opens">${parts.join('')}</div>` : '';
}

function renderTurn(key, t, done) {
  return `<div class="turn ${done ? 'checked' : ''}">
      <label class="turn-main">
        <input type="checkbox" data-action-key="${esc(key)}" ${done ? 'checked' : ''} />
        <span class="turn-do">${richText(t.do)}</span>
      </label>
      <div class="turn-extra">
        ${openTargetsHtml(t)}
        ${t.why ? `<span class="turn-why">${richText(t.why)}</span>` : ''}
      </div>
    </div>`;
}

function fixHandoffsFor(parentId, idx) {
  return state.handoffs.filter((x) => x.kind === 'fix' && x.fixes?.handoffId === parentId && x.fixes?.attentionIndex === idx);
}

function findingStatus(parentId, idx) {
  const fixes = fixHandoffsFor(parentId, idx);
  const done = fixes.find((x) => x.receipt);
  const running = fixes.find((x) => !x.receipt && Date.now() - Date.parse(x.createdAt) < 45 * 60000
    && (!done || Date.parse(x.createdAt) > Date.parse(done.createdAt)));
  const turns = done ? receiptTurns(done) : [];
  if (done && ['fixed', 'clean'].includes(done.receipt.result)) return { kind: 'fixed', fix: done, turns };
  if (state.checkedActions[keepKey(parentId, idx)]) return { kind: 'kept', fix: done, turns };
  if (running) return { kind: 'fixing', fix: running, turns };
  // The agent did its part and left the last step to the person: open until they tick it off, done after that.
  if (done && done.receipt.result === 'needs-you' && turns.length) {
    return { kind: turns.some((x) => !x.done) ? 'turn' : 'fixed', fix: done, turns };
  }
  return { kind: 'open', fix: done, turns };
}

function renderFinding(h, a, i, st, from = '') {
  const fk = findingKey(h.id, i);
  const kk = keepKey(h.id, i);
  const isOpen = state.openFindings.has(fk);
  const agent = currentAgent();
  const note = state.fixNotes[fk];

  let pill = '';
  if (st.kind === 'fixed') pill = `<span class="finding-pill pill-fixed">${st.fix?.receipt?.result === 'fixed' ? 'Fixed' : 'Done'}</span>`;
  else if (st.kind === 'turn') pill = '<span class="finding-pill pill-turn">Your step</span>';
  else if (st.kind === 'fixing') pill = '<span class="finding-pill pill-fixing"><span class="spinner"></span> Fixing</span>';
  else if (st.kind === 'kept') pill = '<span class="finding-pill pill-kept">Kept as is</span>';

  const cmdHtml = a.command ? `
      <div class="cmd-row">
        <code class="cmd-code">$ ${esc(a.command)}</code>
        <button class="cmd-copy" data-copy="${esc(a.command)}" data-copy-label="Copied">Copy</button>
      </div>` : '';

  const targets = [
    ...(a.opens || []).map(openButton),
    ...(a.settings || []).map(settingButton),
    ...(a.openText ? [`<span class="setting-chip">${esc(a.openText)}</span>`] : [])
  ].filter(Boolean);

  // An earlier fix attempt that did not close this out is said plainly, with what the agent reported.
  const earlier = st.fix?.receipt && (st.kind === 'open' || st.kind === 'kept')
    ? `<p class="finding-note">${esc(st.fix.agentLabel || 'Your agent')} looked at this ${esc(fmtRelative(st.fix.receiptAt))}${st.fix.receipt.summary ? `: ${richText(st.fix.receipt.summary)}` : ' and left it as it was.'}</p>`
    : '';
  const turnsHtml = (st.turns || []).map((x) => renderTurn(x.key, x.t, x.done)).join('');

  let actionsHtml = '';
  if (st.kind === 'turn') {
    const who = esc(st.fix?.agentLabel || 'Your agent');
    actionsHtml = `${st.fix.receipt.summary ? `<p class="finding-note">${who} did its part: ${richText(st.fix.receipt.summary)}</p>` : ''}
      <div class="finding-turns">${turnsHtml}</div>
      <div class="finding-actions">
        <button class="keep-btn" data-keep-key="${esc(kk)}" data-keep-val="1" title="Accept this as intentional so it stops flagging.">Keep as is</button>
      </div>`;
  } else if (st.kind === 'open') {
    const fixTip = agent?.canLaunch
      ? `Opens a terminal with ${agent.label} focused on this one finding. Nothing runs until you press Enter, and it asks before changing anything.`
      : `Copies a focused remediation prompt for ${agent?.label || 'your agent'}.`;
    actionsHtml = `${earlier}<div class="finding-actions">
        ${!STATIC && agent ? `<button class="fix-btn" data-fix-handoff="${esc(h.id)}" data-fix-index="${i}" data-launch="1" title="${esc(fixTip)}">${st.fix?.receipt ? 'Try again' : 'Fix'} with ${esc(agent.label)}</button>` : ''}
        ${targets.join('')}
        <button class="keep-btn" data-keep-key="${esc(kk)}" data-keep-val="1" title="Accept this as intentional so it stops flagging.">Keep as is</button>
      </div>`;
  } else if (st.kind === 'kept') {
    actionsHtml = `${earlier}<div class="finding-actions">
        ${targets.join('')}
        <button class="keep-btn" data-keep-key="${esc(kk)}" data-keep-val="0">Reopen</button>
      </div>`;
  } else if (st.kind === 'fixing') {
    const who = esc(st.fix?.agentLabel || 'your agent');
    actionsHtml = `<p class="finding-note">${st.fix?.launched ? `Handed to ${who}. Press Enter in its terminal window if you have not yet.` : `Prompt prepared for ${who}.`} The result will appear here.</p>
      <div class="finding-actions">
        ${targets.join('')}
        ${!STATIC && st.fix ? `<button class="keep-btn" data-cancel-handoff="${esc(st.fix.id)}" data-cancel-key="${esc(fk)}">Cancel</button>` : ''}
        <button class="keep-btn" data-keep-key="${esc(kk)}" data-keep-val="1" title="Accept this as intentional so it stops flagging.">Keep as is</button>
      </div>`;
  } else if (st.kind === 'fixed') {
    const who = esc(st.fix?.agentLabel || 'your agent');
    const summary = st.fix?.receipt?.summary;
    const verb = st.fix?.receipt?.result === 'fixed' ? 'Fixed by' : 'Closed out with';
    actionsHtml = `<p class="finding-resolved">${verb} ${who}${summary ? `: ${richText(summary)}` : '.'}</p>${turnsHtml ? `<div class="finding-turns">${turnsHtml}</div>` : ''}`;
  }

  return `
          <details class="finding finding-${st.kind}" data-finding-key="${esc(fk)}"${isOpen ? ' open' : ''}>
            <summary><span class="finding-title">${richText(a.title)}</span>${pill}</summary>
            ${a.detail ? `<p>${richText(a.detail)}</p>` : ''}
            ${a.where ? `<p class="finding-where">Where: ${esc(a.where)}</p>` : ''}
            ${from ? `<p class="finding-from">Found while checking: ${esc(from.slice(0, 90))}</p>` : ''}
            ${st.kind === 'fixed' ? '' : cmdHtml}
            ${actionsHtml}
            ${note ? `<p class="handoff-status finding-note">${esc(note)}</p>` : ''}
          </details>`;
}

function receiptLine(h) {
  const who = esc(h.agentLabel || 'your agent');
  if (!h.receipt) {
    return `<div class="receipt receipt-waiting"><span class="spinner"></span><span class="receipt-waiting-text">${h.launched ? `Handed to ${who}` : `Prompt made for ${who}`} (${esc(fmtRelative(h.createdAt))}). ${h.launched ? 'Press Enter in its terminal window if you have not yet. ' : ''}The result will appear here.</span>${!STATIC ? `<button class="keep-btn" data-cancel-handoff="${esc(h.id)}" data-cancel-incident="${esc(h.incidentId)}">Cancel</button>` : ''}</div>`;
  }
  const r = h.receipt;
  const turns = allTurns(h);
  const left = turns.filter((x) => !x.done).length;
  const items = r.attention.map((a, i) => ({ a, i, st: findingStatus(h.id, i) }));
  const openCount = items.filter((x) => ['open', 'fixing', 'turn'].includes(x.st.kind)).length;
  const fixedCount = items.filter((x) => x.st.kind === 'fixed').length;
  const keptCount = items.filter((x) => x.st.kind === 'kept').length;

  // One headline that says where things stand, before any detail.
  let tone = 'ok';
  let headline = 'All clear';
  if (openCount) {
    tone = 'attention';
    headline = `${openCount} thing${openCount === 1 ? '' : 's'} found on your machine to fix or keep`;
    if (left) headline += ` · ${left} quick step${left === 1 ? '' : 's'} for you`;
  } else if (left) {
    tone = 'turn';
    headline = `${fixedCount ? 'Fixed' : r.attention.length ? 'All decided' : 'Nothing wrong found'} · ${left} quick step${left === 1 ? '' : 's'} left for you`;
  } else if (fixedCount || (r.result === 'fixed' && !openCount)) {
    headline = 'Fixed';
  } else if (keptCount) {
    headline = 'All decided';
  } else if (turns.length) {
    headline = 'All clear, and you have done your part';
  }

  const countLabel = openCount < r.attention.length
    ? `${openCount} open of ${r.attention.length}`
    : `${r.attention.length}`;

  const attentionHtml = r.attention.length ? `
      <div class="receipt-section">
        <div class="receipt-h receipt-h-found"><span>Found on your machine</span><span class="receipt-count">${esc(countLabel)}</span></div>
        <p class="receipt-explain">What your agent turned up while checking, whether or not it is part of this story. Fix each one, or keep it on purpose.</p>
        ${items.map(({ a, i, st }) => renderFinding(h, a, i, st)).join('')}
      </div>` : '';

  const fineHtml = r.lookedFine.length ? `
      <details class="receipt-section fine">
        <summary class="receipt-h"><span>Looked fine</span><span class="receipt-count">${r.lookedFine.length} checked</span></summary>
        <ul class="fine-list">${r.lookedFine.map((s) => `<li>${richText(s)}</li>`).join('')}</ul>
      </details>` : '';

  return `<div class="receipt receipt-tone-${tone}">
      <div class="receipt-head">
        <span class="receipt-headline">${esc(headline)}</span>
        <span class="receipt-by">${who} checked ${esc(fmtRelative(h.receiptAt))}</span>
      </div>
      ${r.summary ? `<p class="receipt-summary">${richText(r.summary)}</p>` : ''}
      ${attentionHtml}${fineHtml}
    </div>`;
}

// The outcome of a handoff, shown first on the card in two plain parts: what the agent fixed, and what is left for
// the person. Everything else in the receipt (what it looked at, what needs a decision) sits lower down.
function renderNeedBlock(inc) {
  const h = state.handoffs.find((x) => x.incidentId === inc.id && x.kind !== 'fix' && x.receipt);
  if (!h) return '';
  const r = h.receipt;
  const who = esc(h.agentLabel || 'your agent');
  const turns = allTurns(h);
  const left = turns.filter((x) => !x.done).length;
  const childChanges = state.handoffs
    .filter((x) => x.kind === 'fix' && x.fixes?.handoffId === h.id && x.receipt)
    .flatMap((x) => x.receipt.changes || []);
  const allChanges = [...r.changes, ...childChanges];
  const openFindings = r.attention.filter((_a, i) => {
    const k = findingStatus(h.id, i).kind;
    return k === 'open' || k === 'fixing' || k === 'turn';
  }).length;

  const nothing = openFindings
    ? `Nothing yet. It found ${openFindings} thing${openFindings === 1 ? '' : 's'} on your machine for you to fix or keep (see below).`
    : 'Nothing needed fixing.';
  const fixedHtml = allChanges.length
    ? `<ul class="fixed-list">${allChanges.map((c) => `<li>${richText(c.what)}${c.approvedByPerson ? ' <span class="need-count">you approved this</span>' : ''}</li>`).join('')}</ul>`
    : `<p class="fixed-none">${esc(nothing)}</p>`;

  const needHtml = turns.length
    ? turns.map((x) => renderTurn(x.key, x.t, x.done)).join('')
    : '<p class="fixed-none">Nothing. You are done with this one.</p>';

  return `<div class="outcome ${left ? 'outcome-open' : 'outcome-done'}">
      <div class="outcome-by">${who} checked this ${esc(fmtRelative(h.receiptAt))}</div>
      <div class="outcome-part">
        <div class="need-h"><span class="fixed-title">What the agent fixed</span>${allChanges.length ? `<span class="need-count">${allChanges.length}</span>` : ''}</div>
        ${fixedHtml}
      </div>
      <div class="outcome-part need">
        <div class="need-h">
          <span class="need-title">You need to do this</span>
          ${turns.length ? `<span class="need-count">${turns.length - left} of ${turns.length} done</span>` : ''}
        </div>
        ${needHtml}
      </div>
    </div>`;
}

function wireCopyButtons(root) {
  root.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy);
        btn.textContent = btn.dataset.copyLabel || 'Copied. Paste it in the address bar';
      } catch {
        btn.textContent = btn.dataset.copy;
      }
    });
  });
}

async function openSetting(id, btn) {
  if (STATIC) return;
  const orig = btn.textContent;
  btn.disabled = true;
  try {
    await fetchJson('/api/open-setting', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id })
    });
    btn.textContent = 'Opened';
    setTimeout(() => { btn.textContent = orig; btn.disabled = false; }, 1600);
  } catch (err) {
    btn.textContent = err.message;
    setTimeout(() => { btn.textContent = orig; btn.disabled = false; }, 3000);
  }
}

async function fixFinding(handoffId, attentionIndex, launch) {
  if (STATIC) return;
  const agent = currentAgent();
  if (!agent) return;
  const fk = findingKey(handoffId, attentionIndex);
  state.openFindings.add(fk);
  const wantLaunch = launch && agent.canLaunch;
  state.fixNotes[fk] = wantLaunch ? `Opening ${agent.label}...` : 'Preparing remediation prompt...';
  renderIncidents();
  try {
    const out = await fetchJson('/api/handoff/fix', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ handoffId, attentionIndex, agent: agent.id, launch: wantLaunch })
    });
    let copied = false;
    if (!out.launched) {
      try { await navigator.clipboard.writeText(out.prompt); copied = true; } catch { copied = false; }
    }
    if (out.launched) {
      state.fixNotes[fk] = `${out.agentLabel} is ready in a new terminal window. Press Enter there to start; it inspects first and asks before changing anything.`;
    } else if (copied) {
      state.fixNotes[fk] = `Remediation prompt copied. ${out.pasteHint || `Paste it into ${out.agentLabel}.`}${out.launchError ? ` (${out.launchError}.)` : ''}`;
    } else {
      state.fixNotes[fk] = `Could not reach clipboard. Prompt saved at ${out.promptPath}`;
    }
    await refreshHandoffs();
    startHandoffPolling();
  } catch (err) {
    state.fixNotes[fk] = `Could not start fix: ${err.message}`;
  }
  renderIncidents();
}

async function cancelPendingHandoff(id, { fixKey = '', incidentId = '' } = {}) {
  if (STATIC) return;
  try {
    await fetchJson('/api/handoff/cancel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id })
    });
    const said = 'Cancelled. If its terminal window is still open, close it without pressing Enter.';
    if (fixKey) state.fixNotes[fixKey] = said;
    if (incidentId) state.handoffNotes[incidentId] = said;
    await refreshHandoffs();
    renderIncidents();
  } catch (err) {
    if (fixKey) state.fixNotes[fixKey] = `Could not cancel: ${err.message}`;
    else if (incidentId) state.handoffNotes[incidentId] = `Could not cancel: ${err.message}`;
    renderIncidents();
  }
}

function wireRemediationActions(root) {
  root.querySelectorAll('[data-open-setting]').forEach((btn) => {
    btn.addEventListener('click', () => openSetting(btn.dataset.openSetting, btn));
  });
  root.querySelectorAll('[data-fix-handoff]').forEach((btn) => {
    btn.addEventListener('click', () => fixFinding(btn.dataset.fixHandoff, Number(btn.dataset.fixIndex), btn.dataset.launch === '1'));
  });
  root.querySelectorAll('[data-cancel-handoff]').forEach((btn) => {
    btn.addEventListener('click', () => cancelPendingHandoff(btn.dataset.cancelHandoff, {
      fixKey: btn.dataset.cancelKey || '',
      incidentId: btn.dataset.cancelIncident || ''
    }));
  });
  root.querySelectorAll('[data-keep-key]').forEach((btn) => {
    btn.addEventListener('click', () => toggleAction(btn.dataset.keepKey, btn.dataset.keepVal === '1'));
  });
  root.querySelectorAll('[data-toggle-machine]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.showAllMachine = !state.showAllMachine;
      renderIncidents();
    });
  });
  root.querySelectorAll('details[data-finding-key]').forEach((el) => {
    el.addEventListener('toggle', () => {
      if (el.open) state.openFindings.add(el.dataset.findingKey);
      else state.openFindings.delete(el.dataset.findingKey);
    });
  });
}

function renderHandoffRow(inc) {
  if (STATIC) {
    // The demo cannot open an agent on your machine, so the button copies the same prompt for you to paste.
    const books = (inc.playbooks || []).length;
    const note = state.handoffNotes[inc.id];
    const shown = state.shownPrompts[inc.id];
    return `<div class="tldr-row">
      <span class="tldr-k">Agent</span>
      <div class="handoff">
        <div class="handoff-actions">
          <button class="handoff-btn" data-handoff="${esc(inc.id)}" title="Copies a ready-made prompt. Paste it into Claude Code, Codex, Antigravity or any agent on your own machine.">Copy the prompt for your agent</button>
          <button class="handoff-copy" data-handoff-show="${esc(inc.id)}">${shown ? 'Hide prompt' : 'Read it first'}</button>
          <span class="handoff-scope">${books ? `${Number(books)} reviewed check${books === 1 ? '' : 's'}` : 'guided, read-only'} · your agent runs it on your machine; this page sends nothing</span>
        </div>
        ${note ? `<span class="handoff-status">${esc(note)}</span>` : ''}
        ${shown ? `<pre class="handoff-prompt">${esc(shown)}</pre>` : ''}
      </div>
    </div>`;
  }
  const agent = currentAgent();
  if (!agent) return '';
  // Show the newest finished check. A handoff still in progress is shown too, but only while it is recent:
  // an abandoned one must not hide a result that already came back.
  const mine = state.handoffs.filter((h) => h.incidentId === inc.id && h.kind !== 'fix');
  const done = mine.find((h) => h.receipt);
  const running = mine.find((h) => !h.receipt && Date.now() - Date.parse(h.createdAt) < 45 * 60000
    && (!done || Date.parse(h.createdAt) > Date.parse(done.createdAt)));
  const books = (inc.playbooks || []).length;
  const note = state.handoffNotes[inc.id];
  const tip = agent.canLaunch
    ? `Opens a terminal with ${agent.label} ready to go. Nothing runs until you press Enter there.`
    : `${agent.label} has no launcher on this machine, so the prompt is copied for you to paste.`;
  return `<div class="tldr-row">
      <span class="tldr-k">Agent</span>
      <div class="handoff">
        <div class="handoff-actions">
          <button class="handoff-btn" data-handoff="${esc(inc.id)}" data-launch="1" title="${esc(tip)}">Give this to ${esc(agent.label)}</button>
          <button class="handoff-copy" data-handoff="${esc(inc.id)}" title="Copy the same prompt to paste into any agent.">Copy prompt</button>
          <span class="handoff-scope">${books ? `${Number(books)} reviewed check${books === 1 ? '' : 's'}` : 'guided, read-only'} · runs on this machine with your own logins</span>
        </div>
        ${note ? `<span class="handoff-status">${esc(note)}</span>` : ''}
        ${running ? receiptLine(running) : ''}
        ${done ? receiptLine(done) : ''}
      </div>
    </div>`;
}

async function loadAgentsAndHandoffs() {
  try {
    state.playbooks = (await fetchJson('/api/playbooks')).playbooks || [];
  } catch {
    state.playbooks = [];
  }
  if (STATIC) return;
  try {
    const [{ agents }, { handoffs }] = await Promise.all([fetchJson('/api/agents'), fetchJson('/api/handoffs')]);
    state.agents = agents || [];
    state.handoffs = handoffs || [];
    let saved = null;
    try { saved = localStorage.getItem('blastradius-agent'); } catch { saved = null; }
    state.agentId = state.agents.some((a) => a.id === saved) ? saved : (state.agents.find((a) => a.canLaunch) || state.agents[0])?.id;
    els.agentSelect.innerHTML = state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.label)}${a.canLaunch ? '' : ' (copy and paste)'}</option>`).join('');
    els.agentSelect.value = state.agentId;
  } catch (err) {
    console.error('Failed loading agents:', err);
  }
}

function appliedReceipts() {
  try { return JSON.parse(localStorage.getItem(APPLIED_RECEIPTS_KEY)) || {}; } catch { return {}; }
}

async function refreshHandoffs() {
  try {
    const { handoffs } = await fetchJson('/api/handoffs');
    const before = JSON.stringify(state.handoffs);
    state.handoffs = handoffs || [];

    // A check receipt that came back clean or fixed with nothing left for the person ticks that incident's boxes, once per receipt.
    const applied = appliedReceipts();
    for (const h of state.handoffs) {
      if (h.kind === 'fix' || !h.receipt || applied[h.id] || !['clean', 'fixed'].includes(h.receipt.result) || h.receipt.yourTurn.length) continue;
      applied[h.id] = true;
      const inc = (state.digest?.incidents || []).find((i) => i.id === h.incidentId);
      for (const act of inc?.lockItDown || []) {
        const k = actionKey(inc.id, act);
        if (!state.checkedActions[k]) await toggleAction(k, true);
      }
    }
    try { localStorage.setItem(APPLIED_RECEIPTS_KEY, JSON.stringify(applied)); } catch { /* ticks still apply for this page view */ }

    if (JSON.stringify(state.handoffs) !== before) renderIncidents();
    const waiting = state.handoffs.some((h) => !h.receipt && Date.now() - Date.parse(h.createdAt) < 2 * 3600000);
    if (!waiting) stopHandoffPolling();
  } catch {
    stopHandoffPolling();
  }
}

function startHandoffPolling() {
  if (!state.handoffTimer) state.handoffTimer = setInterval(refreshHandoffs, 5000);
}

function stopHandoffPolling() {
  if (state.handoffTimer) {
    clearInterval(state.handoffTimer);
    state.handoffTimer = null;
  }
}

// ---------- Checkups: run any reviewed check on demand ----------
//
// Playbooks normally appear on an incident they match. A checkup runs one without waiting for it to be in the news.
// It uses the same handoff and the same receipts; the "incident" id is just checkup-<playbook id>.

const checkupId = (playbookId) => `checkup-${playbookId}`;

function renderCheckups() {
  if (!els.checkupList) return;
  if (!state.playbooks.length) {
    els.checkupList.innerHTML = '';
    return;
  }
  const agent = currentAgent();
  els.checkupList.innerHTML = state.playbooks.map((p) => {
    const id = checkupId(p.id);
    const done = state.handoffs.find((h) => h.incidentId === id && h.kind !== 'fix' && h.receipt);
    const running = state.handoffs.find((h) => h.incidentId === id && h.kind !== 'fix' && !h.receipt && Date.now() - Date.parse(h.createdAt) < 45 * 60000
      && (!done || Date.parse(h.createdAt) > Date.parse(done.createdAt)));
    const note = state.handoffNotes[id];
    const shown = state.shownPrompts[id];
    const label = STATIC ? 'Copy prompt' : agent ? `Run with ${agent.label}` : 'Run';
    const last = done ? `Last run ${fmtRelative(done.receiptAt)}` : 'Not run yet';
    return `<div class="checkup" data-checkup="${esc(id)}">
        <div class="checkup-top">
          <div>
            <div class="checkup-title">${esc(p.title)}</div>
            <div class="checkup-last">${esc(last)}</div>
          </div>
          <button class="handoff-btn" data-handoff="${esc(id)}" data-launch="1">${esc(label)}</button>
        </div>
        ${STATIC ? `<button class="handoff-copy" data-handoff-show="${esc(id)}">${shown ? 'Hide prompt' : 'Read it first'}</button>` : ''}
        ${note ? `<span class="handoff-status">${esc(note)}</span>` : ''}
        ${shown ? `<pre class="handoff-prompt">${esc(shown)}</pre>` : ''}
        ${running ? receiptLine(running) : ''}
        ${done ? renderNeedBlock({ id }) + receiptLine(done) : ''}
      </div>`;
  }).join('');

  els.checkupList.querySelectorAll('[data-handoff]').forEach((btn) => {
    btn.addEventListener('click', () => handOff(btn.dataset.handoff, btn.dataset.launch === '1'));
  });
  els.checkupList.querySelectorAll('[data-handoff-show]').forEach((btn) => {
    btn.addEventListener('click', () => staticHandOff(btn.dataset.handoffShow, true));
  });
  wireActionBoxes(els.checkupList);
  wireCopyButtons(els.checkupList);
  wireRemediationActions(els.checkupList);
}

// Demo only: prompts were built with the snapshot, so copying one needs no server and sends nothing.
async function staticHandOff(incidentId, showOnly) {
  try {
    const hours = Number(state.hours);
    if (!state.staticPrompts[hours]) {
      const res = await fetch(`snapshot/handoffs-${hours}h.json`);
      if (!res.ok) throw new Error('This snapshot has no agent prompts.');
      state.staticPrompts[hours] = await res.json();
    }
    const prompt = state.staticPrompts[hours][incidentId];
    if (!prompt) throw new Error('No prompt for this incident in the snapshot.');
    if (showOnly) {
      if (state.shownPrompts[incidentId]) delete state.shownPrompts[incidentId];
      else state.shownPrompts[incidentId] = prompt;
    } else {
      try {
        await navigator.clipboard.writeText(prompt);
        state.handoffNotes[incidentId] = 'Copied. Paste it into your own agent on your own machine. It checks first and asks before changing anything.';
      } catch {
        state.shownPrompts[incidentId] = prompt;
        state.handoffNotes[incidentId] = 'Your browser blocked the clipboard, so the prompt is shown below to copy by hand.';
      }
    }
  } catch (err) {
    state.handoffNotes[incidentId] = err.message;
  }
  renderIncidents();
}

async function handOff(incidentId, launch) {
  if (STATIC) return staticHandOff(incidentId, false);
  const agent = currentAgent();
  if (!agent) return;
  const wantLaunch = launch && agent.canLaunch;
  state.handoffNotes[incidentId] = wantLaunch ? `Opening ${agent.label}...` : 'Preparing the prompt...';
  renderIncidents();
  try {
    const out = await fetchJson('/api/handoff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ incidentId, hours: state.hours, agent: agent.id, launch: wantLaunch })
    });
    let copied = false;
    if (!out.launched) {
      try { await navigator.clipboard.writeText(out.prompt); copied = true; } catch { copied = false; }
    }
    if (out.launched) {
      state.handoffNotes[incidentId] = `${out.agentLabel} is ready in a new terminal window, showing a TL;DR and the full prompt. Press Enter there to start it; nothing runs until you do.`;
    } else if (copied) {
      state.handoffNotes[incidentId] = `Prompt copied. ${out.pasteHint || `Paste it into ${out.agentLabel}.`}${out.launchError ? ` (${out.launchError}.)` : ''}`;
    } else {
      state.handoffNotes[incidentId] = `Could not reach the clipboard. The prompt is saved at ${out.promptPath}`;
    }
    await refreshHandoffs();
    startHandoffPolling();
  } catch (err) {
    state.handoffNotes[incidentId] = `Could not hand this over: ${err.message}`;
  }
  renderIncidents();
}

// Wire events
els.agentSelect.addEventListener('change', () => {
  state.agentId = els.agentSelect.value;
  try { localStorage.setItem('blastradius-agent', state.agentId); } catch { /* choice lasts for this page view */ }
  renderIncidents();
});

els.rolePresetSelect.addEventListener('change', () => {
  const preset = state.presets.find((p) => p.id === els.rolePresetSelect.value);
  if (preset) {
    els.roleTitleInput.value = preset.roleTitle;
    els.roleStackInput.value = preset.stackContext;
  }
});

els.roleTitleInput.addEventListener('input', () => {
  const match = state.presets.find((p) => p.roleTitle === els.roleTitleInput.value.trim());
  els.rolePresetSelect.value = match ? match.id : 'custom';
});

els.applyRoleBtn.addEventListener('click', triggerRefresh);
els.refreshBtn.addEventListener('click', triggerRefresh);

document.querySelectorAll('.pill[data-hours]').forEach((btn) => {
  btn.addEventListener('click', () => {
    state.hours = Number(btn.dataset.hours);
    syncWindowPills();
    loadDigest(state.hours);
  });
});

document.querySelectorAll('.pill[data-view]').forEach((btn) => {
  btn.addEventListener('click', () => {
    state.viewMode = btn.dataset.view;
    document.querySelectorAll('.pill[data-view]').forEach((b) => b.classList.toggle('active', b === btn));
    renderIncidents();
  });
});

document.querySelectorAll('.kpi[data-verdict]').forEach((btn) => {
  btn.addEventListener('click', () => setVerdictFilter(btn.dataset.verdict));
});

els.searchInput.addEventListener('input', (e) => {
  state.search = e.target.value;
  renderIncidents();
});

els.exportBtn.addEventListener('click', () => {
  window.location.href = STATIC ? `snapshot/digest-${Number(state.hours)}h.md` : `/api/export/markdown?hours=${state.hours}`;
});
els.configBtn.addEventListener('click', openDrawer);
els.closeDrawerBtn.addEventListener('click', closeDrawer);
els.drawerBackdrop.addEventListener('click', closeDrawer);

document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('sourcesTab').classList.toggle('hidden', btn.dataset.tab !== 'sourcesTab');
    document.getElementById('profileTab').classList.toggle('hidden', btn.dataset.tab !== 'profileTab');
  });
});

els.saveProfileBtn.addEventListener('click', async () => {
  try {
    const parsed = JSON.parse(els.profileEditor.value);
    await fetchJson('/api/profile', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(parsed)
    });
    await loadPresetsAndProfile();
    els.profileSaveStatus.textContent = 'Saved to data/profile.local.json! Click Refresh Digest to apply.';
  } catch (err) {
    els.profileSaveStatus.textContent = `Invalid JSON: ${err.message}`;
  }
});

// A link from the agent's terminal (…/#h-<id>) lands on the result of that handoff: its findings are opened, the
// story is unfolded if it had been put away, and the page scrolls there.
function showHandoffFromLink() {
  const id = (window.location.hash || '').slice(1);
  if (!/^h-[0-9a-f]{12}$/.test(id)) return;
  const h = state.handoffs.find((x) => x.id === id);
  if (!h) return;
  const parentId = h.kind === 'fix' ? h.fixes?.handoffId : h.id;
  const parent = state.handoffs.find((x) => x.id === parentId) || h;
  const keys = h.kind === 'fix'
    ? [findingKey(parentId, h.fixes?.attentionIndex)]
    : (parent.receipt?.attention || []).map((_a, i) => findingKey(parentId, i));
  keys.forEach((k) => state.openFindings.add(k));
  state.showAllMachine = true;
  state.showDealt = true;
  state.openedLow.add(parent.incidentId);
  if (state.verdictFilter !== 'ATTENTION') setVerdictFilter('ATTENTION'); else renderIncidents();
  const attr = (v) => String(v).replace(/["\\]/g, '');
  const target = keys.map((k) => document.querySelector(`.machine-panel details[data-finding-key="${attr(k)}"]`)).find(Boolean)
    || document.querySelector(`#incidentList article[data-id="${attr(parent.incidentId)}"]`)
    || document.querySelector(`[data-checkup="${attr(parent.incidentId)}"]`);
  if (!target) return;
  target.classList.add('linked-to');
  target.scrollIntoView({ block: 'start' });
}

// Boot
await Promise.all([loadPresetsAndProfile(), loadState(), loadAgentsAndHandoffs()]);
await loadDigest(168);
if (!STATIC) {
  showHandoffFromLink();
  window.addEventListener?.('hashchange', showHandoffFromLink);
}
if (!STATIC && state.handoffs.some((h) => !h.receipt)) startHandoffPolling();
if (!STATIC) {
  try {
    const { activeJob } = await fetchJson('/api/status');
    if (activeJob?.running) {
      els.refreshBtn.disabled = true;
      els.applyRoleBtn.disabled = true;
      els.jobBanner.classList.remove('hidden');
      els.jobLogText.textContent = activeJob.logs?.[activeJob.logs.length - 1] || 'Refreshing threat feeds...';
      pollRefreshStatus();
    }
  } catch {
    // status check is best-effort on load
  }
}

if (STATIC) {
  // Read-only: nothing here can start a run or change a profile.
  for (const el of [els.refreshBtn, els.applyRoleBtn, els.rolePresetSelect, els.roleTitleInput, els.roleStackInput, els.engineSelect, els.saveProfileBtn, els.profileEditor]) {
    el.disabled = true;
    el.title = 'Disabled in the read-only demo. Run BlastRadius locally to use this.';
  }
  els.demoSnapshotDate.textContent = state.digest ? new Date(state.digest.generatedAt).toISOString().slice(0, 10) : 'unknown date';
  els.agentPick.classList.add('hidden');
  els.demoBanner.classList.remove('hidden');
}
