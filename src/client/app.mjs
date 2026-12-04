import { GrpcWebSignalingClient } from './grpc-client.mjs';
import { initPrismOptics } from './prism-optics.mjs';
import { WebGnzPeerEngine } from './webrtc-transfer.mjs';
import {
  createPeerSessionKeys,
  formatShortFingerprint,
  randomHex,
  sha256Hex,
} from './zta-crypto.mjs';

const $ = (id) => document.getElementById(id);

const els = {
  localFp: $('local-fp'),
  avatarInner: document.querySelector('.avatar-inner'),
  displayName: $('display-name'),
  stepIdentity: $('step-identity'),
  stepRoom: $('step-room'),
  stepTrust: $('step-trust'),
  stepTransfer: $('step-transfer'),
  pctIdentity: $('pct-identity'),
  pctRoom: $('pct-room'),
  pctVerify: $('pct-verify'),
  pctTunnel: $('pct-tunnel'),
  statIdentity: $('stat-identity'),
  statRoom: $('stat-room'),
  statVerify: $('stat-verify'),
  statTunnel: $('stat-tunnel'),
  svgColWashes: [1, 2, 3, 4].map((n) => $(`svg-col-wash-${n}`)),
  svgStages: [1, 2, 3, 4].map((n) => $(`svg-stage-${n}`)),
  svgBridges: [1, 2, 3].map((n) => $(`svg-bridge-${n}`)),
  guidanceBanner: $('guidance-banner'),
  guidanceText: $('guidance-text'),
  roomStatusBadge: $('room-status-badge'),
  ztaStatusBadge: $('zta-status-badge'),
  dcStatusBadge: $('dc-status-badge'),
  lobbyView: $('lobby-view'),
  tabCreate: $('tab-create'),
  tabJoin: $('tab-join'),
  panelCreate: $('panel-create'),
  panelJoin: $('panel-join'),
  btnCreateRoom: $('btn-create-room'),
  joinRoomId: $('join-room-id'),
  joinSecret: $('join-secret'),
  btnJoinRoom: $('btn-join-room'),
  inviteBox: $('invite-box'),
  activeRoomId: $('active-room-id'),
  roomTtl: $('room-ttl'),
  shareUrlInput: $('share-url-input'),
  btnCopyLink: $('btn-copy-link'),
  btnHeaderCopy: $('btn-header-copy'),
  btnCopyRoom: $('btn-copy-room'),
  btnLeaveRoom: $('btn-leave-room'),
  ztaEmpty: $('zta-empty'),
  ztaPeerDetails: $('zta-peer-details'),
  remoteName: $('remote-name'),
  remoteFp: $('remote-fp'),
  sasCard: $('sas-card'),
  sasDigits: $('sas-digits'),
  btnTrustPeer: $('btn-trust-peer'),
  btnRevokePeer: $('btn-revoke-peer'),
  btnRefreshIce: $('btn-refresh-ice'),
  natRouteText: $('nat-route-text'),
  natState: $('nat-state'),
  natLocal: $('nat-local'),
  natRemote: $('nat-remote'),
  natRtt: $('nat-rtt'),
  barLocalIce: $('bar-local-ice'),
  barRemoteIce: $('bar-remote-ice'),
  dropzone: $('dropzone'),
  fileInput: $('file-input'),
  dropHint: $('drop-hint'),
  transfersList: $('transfers-list'),
  btnClearTransfers: $('btn-clear-transfers'),
  auditLog: $('audit-log'),
  btnClearLog: $('btn-clear-log'),
  btnTopActivity: $('btn-top-activity'),
  activityDot: $('activity-dot'),
  toastStack: $('toast-stack'),
  sectionOverview: $('section-overview'),
  sectionNetwork: $('section-network'),
  sectionTransfers: $('section-transfers'),
  sectionStats: $('section-stats'),
  sectionAudit: $('section-audit'),
  pageTitle: $('page-title'),
  statFilesCount: $('stat-files-count'),
  statBytesTotal: $('stat-bytes-total'),
  statVerifiedCount: $('stat-verified-count'),
  statSharedPath: $('stat-shared-path'),
  statSharedLabel: $('stat-shared-label'),
  statSecurityMode: $('stat-security-mode'),
  statProtectionState: $('stat-protection-state'),
  dotMatrixShared: $('dot-matrix-shared'),
  dotMatrixSecurity: $('dot-matrix-security'),
  btnStatsTransfers: $('btn-stats-transfers'),
  btnStatsSecurity: $('btn-stats-security'),
};

const TAG_LABELS = {
  zta: 'Security',
  grpc: 'Room',
  nat: 'Network',
  rtc: 'Tunnel',
  error: 'Error',
  info: 'Info',
};

const grpcClient = new GrpcWebSignalingClient();
let sessionKeys = null;
let engine = null;
let activeRoomId = '';
let activeToken = '';
let activeExpiresAtUnix = 0;
let ttlTimer = null;
let isHost = false;
let currentLogFilter = 'all';
let currentView = 'all';
const transferCards = new Map();
const transferRecords = new Map();

let lastPeerState = {
  remotePeer: null,
  sasCode: '',
  peerVerified: false,
  dataChannelOpen: false,
  connectionState: 'new',
};

let lastNatTelemetry = {
  pathSummary: 'Idle',
  iceConnectionState: 'new',
  connectionState: 'new',
  localCandidateTypes: [],
  remoteCandidateTypes: [],
  rttMs: null,
};

const SVG_BASE_Y = 174;
const SVG_TOP_Y = 18;
const STAGE_BRIDGE_X = [
  [182, 198],
  [372, 388],
  [562, 578],
];
const animatedStageY = [108.5, 130.3, 139.7, 145.9];
const targetStageY = [108.5, 130.3, 139.7, 145.9];
let stageAnimFrame = null;
const REDUCED_MOTION =
  typeof window !== 'undefined' &&
  window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

function createToastGlyph(tone) {
  const ns = 'http://www.w3.org/2000/svg';
  const badge = document.createElement('span');
  badge.className = 'toast-glyph';
  badge.setAttribute('aria-hidden', 'true');

  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '11');
  svg.setAttribute('height', '11');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');

  const addShape = (tag, attrs) => {
    const node = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    svg.appendChild(node);
  };

  if (tone === 'ok') {
    addShape('polyline', { points: '5 12.5 9.5 17 19 7.5' });
  } else if (tone === 'warn') {
    addShape('line', { x1: '12', y1: '7.5', x2: '12', y2: '13.5' });
    addShape('circle', { cx: '12', cy: '17.2', r: '1.1', fill: 'currentColor', stroke: 'none' });
  } else if (tone === 'error') {
    addShape('line', { x1: '7', y1: '7', x2: '17', y2: '17' });
    addShape('line', { x1: '17', y1: '7', x2: '7', y2: '17' });
  } else {
    addShape('line', { x1: '12', y1: '11', x2: '12', y2: '17' });
    addShape('circle', { cx: '12', cy: '7.2', r: '1.1', fill: 'currentColor', stroke: 'none' });
  }

  badge.appendChild(svg);
  return badge;
}

function showToast(message, tone = 'info') {
  const el = document.createElement('div');
  el.className = `toast ${tone}`;
  const text = document.createElement('span');
  text.className = 'toast-text';
  text.textContent = message;
  el.append(createToastGlyph(tone), text);
  els.toastStack.appendChild(el);
  setTimeout(() => el.classList.add('leaving'), 2200);
  setTimeout(() => el.remove(), 2400);
}

function setModeTab(mode) {
  const isCreate = mode === 'create';
  els.tabCreate.classList.toggle('active', isCreate);
  els.tabJoin.classList.toggle('active', !isCreate);
  els.tabCreate.setAttribute('aria-selected', String(isCreate));
  els.tabJoin.setAttribute('aria-selected', String(!isCreate));
  els.panelCreate.classList.toggle('hidden', !isCreate);
  els.panelJoin.classList.toggle('hidden', isCreate);
}

function setTopNavView(view) {
  currentView = view;
  document.querySelector('.app-frame')?.classList.toggle('view-transfers', view === 'transfers');
  for (const btn of document.querySelectorAll('.nav-pill')) {
    btn.classList.toggle('active', btn.dataset.view === view);
  }
  const titles = {
    all: 'Overview',
    transfers: 'Transfers',
    network: 'Network',
    audit: 'Activity',
  };
  if (els.pageTitle) els.pageTitle.textContent = titles[view] || 'Overview';

  const tier2 = document.querySelector('.tier2-grid');
  if (view === 'all') {
    els.sectionOverview.classList.remove('hidden');
    els.sectionNetwork.classList.remove('hidden');
    tier2?.classList.remove('hidden');
    els.sectionTransfers.classList.remove('hidden');
    els.sectionStats.classList.remove('hidden');
    els.sasCard.classList.remove('hidden');
    els.sectionAudit.classList.add('hidden');
  } else if (view === 'transfers') {
    els.sectionOverview.classList.add('hidden');
    els.sectionNetwork.classList.add('hidden');
    tier2?.classList.remove('hidden');
    els.sectionTransfers.classList.remove('hidden');
    els.sectionStats.classList.remove('hidden');
    els.sasCard.classList.remove('hidden');
    els.sectionAudit.classList.add('hidden');
  } else if (view === 'network') {
    els.sectionOverview.classList.remove('hidden');
    els.sectionNetwork.classList.remove('hidden');
    tier2?.classList.add('hidden');
    els.sectionAudit.classList.add('hidden');
  } else if (view === 'audit') {
    els.sectionOverview.classList.add('hidden');
    els.sectionNetwork.classList.add('hidden');
    tier2?.classList.add('hidden');
    els.sectionAudit.classList.remove('hidden');
    els.activityDot?.classList.remove('visible');
  }
}

function addLog(tag, message) {
  const row = document.createElement('div');
  row.className = 'log-line';
  row.dataset.tag = tag;
  if (currentLogFilter !== 'all' && currentLogFilter !== tag) {
    row.classList.add('hidden');
  }

  const time = new Date().toLocaleTimeString([], { hour12: false });
  const tSpan = document.createElement('span');
  tSpan.className = 'muted tabular';
  tSpan.textContent = time;
  const tagSpan = document.createElement('span');
  tagSpan.className = `log-tag ${tag}`;
  tagSpan.textContent = TAG_LABELS[tag] || tag;
  const msgSpan = document.createElement('span');
  msgSpan.textContent = message;
  row.append(tSpan, tagSpan, msgSpan);
  els.auditLog.appendChild(row);
  els.auditLog.scrollTop = els.auditLog.scrollHeight;

  if (currentView !== 'audit') {
    els.activityDot?.classList.add('visible');
  }
}

function applyLogFilter(filter) {
  currentLogFilter = filter;
  for (const pill of document.querySelectorAll('.filter-pill')) {
    pill.classList.toggle('active', pill.dataset.filter === filter);
  }
  for (const row of els.auditLog.children) {
    row.classList.toggle('hidden', filter !== 'all' && row.dataset.tag !== filter);
  }
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatDuration(sec) {
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(m).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
}

function formatCandidateList(types) {
  if (!types || types.length === 0) return '—';
  const labels = {
    host: 'Direct',
    srflx: 'STUN',
    prflx: 'Peer-Discovered',
    relay: 'TURN Relay',
  };
  return [...new Set(types.map((t) => labels[t] || t))].join(' · ');
}

function shortenPathSummary(summary) {
  if (!summary || summary === 'Idle' || summary === 'Negotiating...') return summary || 'Idle';
  if (summary.startsWith('Direct Host')) return 'Direct P2P';
  if (summary.startsWith('STUN NAT')) return 'NAT Punch';
  if (summary.startsWith('TURN Relayed')) return 'TURN Relay';
  return summary;
}

function updateTtlDisplay() {
  if (!activeExpiresAtUnix) {
    els.roomTtl.textContent = '—';
    els.roomTtl.classList.remove('expiring');
    return;
  }
  const left = activeExpiresAtUnix - Math.floor(Date.now() / 1000);
  els.roomTtl.textContent = left > 0 ? formatDuration(left) : 'Expired';
  els.roomTtl.classList.toggle('expiring', left <= 60);
}

function renderDotMatrixColumns(container, cols) {
  if (!container) return;
  const spans = container.querySelectorAll('span');
  cols.forEach((col, idx) => {
    const span = spans[idx];
    if (!span) return;
    const count = Math.max(1, Math.min(5, col.count || 1));
    span.className = col.tone || '';
    if (col.tip) span.title = col.tip;
    while (span.children.length < count) {
      const dot = document.createElement('i');
      dot.className = 'dot-enter';
      span.appendChild(dot);
    }
    while (span.children.length > count) {
      span.lastElementChild?.remove();
    }
  });
}

function updateSharedStatsCard() {
  const pathStr = String(lastNatTelemetry.pathSummary || '').toLowerCase();
  const isConnecting =
    Boolean(activeRoomId && lastPeerState.remotePeer && !lastPeerState.dataChannelOpen) &&
    (lastPeerState.connectionState === 'checking' ||
      lastPeerState.connectionState === 'connecting' ||
      lastNatTelemetry.iceConnectionState === 'checking' ||
      lastNatTelemetry.connectionState === 'connecting');

  let pathLabel = 'Standby';
  if (activeRoomId && lastPeerState.remotePeer) {
    if (pathStr.includes('relay') || pathStr.includes('turn')) pathLabel = 'Relay';
    else if (lastPeerState.dataChannelOpen || pathStr.includes('direct') || pathStr.includes('stun')) pathLabel = 'Direct';
    else if (isConnecting) pathLabel = 'Routing…';
    else pathLabel = 'Pairing';
  }
  if (els.statSharedPath) els.statSharedPath.textContent = pathLabel;

  const records = Array.from(transferRecords.values());
  let totalBytes = 0;
  let verifiedCount = 0;
  let activeTransfer = null;
  for (const t of records) {
    totalBytes += t.bytesTransferred || 0;
    if (t.status === 'completed') verifiedCount += 1;
    if (t.status === 'sending' || t.status === 'receiving') activeTransfer = t;
  }

  els.statFilesCount.textContent = String(records.length);
  els.statFilesCount.title = `${records.length} file(s) · ${verifiedCount} SHA-256 verified`;

  if (activeTransfer && activeTransfer.startedAt > 0) {
    const elapsedSec = Math.max(0.05, (performance.now() - activeTransfer.startedAt) / 1000);
    const mbps = (activeTransfer.bytesTransferred || 0) / elapsedSec / (1024 * 1024);
    if (els.statSharedLabel) els.statSharedLabel.textContent = mbps >= 0.1 ? 'speed' : 'progress';
    els.statBytesTotal.textContent =
      mbps >= 0.1
        ? `${mbps.toFixed(1)} MB/s`
        : `${activeTransfer.size > 0 ? Math.min(100, Math.round((activeTransfer.bytesTransferred / activeTransfer.size) * 100)) : 100}%`;
  } else {
    if (els.statSharedLabel) els.statSharedLabel.textContent = 'volume';
    els.statBytesTotal.textContent = formatBytes(totalBytes);
  }

  // Gradual sculpted emerald waves in original vibrant greens:
  // Standby -> Gentle wave -> Active/1 file (iconic 1-2-1-2-3-5-3-1-2-1) -> Multi-file double crest
  let heights;
  let peakIdx = 5;
  if (records.length === 0) {
    heights = [1, 1, 2, 1, 2, 3, 2, 1, 2, 1];
    peakIdx = 5;
  } else if (records.length === 1) {
    const pct = activeTransfer && activeTransfer.size > 0
      ? Math.min(1, (activeTransfer.bytesTransferred || 0) / activeTransfer.size)
      : 1;
    heights = pct < 0.65
      ? [1, 2, 1, 2, 3, 4, 3, 1, 2, 1]
      : [1, 2, 1, 2, 3, 5, 3, 1, 2, 1];
    peakIdx = 5;
  } else if (records.length === 2) {
    heights = [1, 2, 2, 3, 4, 5, 3, 2, 3, 1];
    peakIdx = 5;
  } else {
    heights = [1, 2, 3, 2, 4, 5, 3, 4, 2, 1];
    peakIdx = 5;
  }

  els.dotMatrixShared?.classList.toggle('is-streaming', Boolean(activeTransfer));

  const cols = heights.map((count, idx) => {
    const tone = idx === peakIdx ? 'peak' : Math.abs(idx - peakIdx) === 1 ? 'lit' : '';
    if (records.length === 0) {
      return { count, tone, tip: 'No files shared yet' };
    }
    const sample = records[idx % records.length];
    return {
      count,
      tone,
      tip: activeTransfer
        ? `Transferring ${activeTransfer.name} (${formatBytes(activeTransfer.bytesTransferred || 0)} / ${formatBytes(activeTransfer.size)})`
        : `${sample.name} · ${formatBytes(sample.size)} · ${sample.status}`,
    };
  });

  renderDotMatrixColumns(els.dotMatrixShared, cols);
}

function updateSecurityStatsCard() {
  const inRoom = Boolean(activeRoomId);
  const remotePeer = lastPeerState.remotePeer;
  const peerVerified = Boolean(lastPeerState.peerVerified);
  const dataChannelOpen = Boolean(lastPeerState.dataChannelOpen);

  els.statVerifiedCount.textContent = peerVerified ? '1' : '0';

  let mode = 'Local';
  let protection = 'Standby';
  let protectionTone = '';
  if (inRoom && !remotePeer) {
    mode = 'Waiting';
    protection = 'Sealed';
  } else if (remotePeer && !peerVerified) {
    mode = 'Verify SAS';
    protection = 'Hold SAS';
    protectionTone = 'warn';
  } else if (peerVerified && !dataChannelOpen) {
    mode = 'Trusted';
    protection = 'Routing';
  } else if (peerVerified && dataChannelOpen) {
    mode = 'Private';
    protection = 'Enforced';
    protectionTone = 'ok';
  }

  if (els.statSecurityMode) els.statSecurityMode.textContent = mode;
  if (els.statProtectionState) {
    els.statProtectionState.textContent = protection;
    els.statProtectionState.className = protectionTone;
  }

  const verifiedFiles = Array.from(transferRecords.values()).filter((t) => t.status === 'completed').length;

  // Gradual sculptural cobalt waves advancing right as cryptographic layers lock in
  let heights;
  let peakIdx = 2;
  if (!inRoom) {
    // Stage 1: Local ECDSA identity keypair
    heights = [1, 1, 2, 1, 2, 2, 2, 1, 1, 1];
    peakIdx = 2;
  } else if (!remotePeer) {
    // Stage 2: Scoped room token waiting for peer
    heights = [1, 1, 2, 1, 3, 2, 2, 2, 1, 1];
    peakIdx = 4;
  } else if (!peerVerified) {
    // Stage 3: ECDH paired, 6-digit SAS awaiting mutual confirmation
    heights = [1, 1, 2, 1, 3, 3, 3, 2, 1, 2];
    peakIdx = 5;
  } else {
    // Stage 4: Trusted & Enforced — exact original asymmetric curve peaking at SAS col 7
    heights = [1, 1, 2, 1, 3, 2, 4, 3, 1, 2];
    peakIdx = 6;
  }

  els.dotMatrixSecurity?.classList.toggle('is-verifying', Boolean(remotePeer && !peerVerified));

  const tips = [
    'ECDSA P-256 identity keypair ready',
    'Local session signature ready',
    inRoom ? 'Scoped room token active' : 'No active room token',
    inRoom ? 'Room capability verified' : 'No active room token',
    remotePeer ? `Peer linked (${remotePeer.displayName})` : 'Awaiting peer ECDH key',
    remotePeer ? 'ECDH shared secret derived' : 'Awaiting peer ECDH key',
    peerVerified ? '6-digit SAS confirmed mutually' : 'SAS verification pending',
    peerVerified ? 'Zero-Trust peer lock enforced' : 'SAS verification pending',
    peerVerified && dataChannelOpen ? 'DTLS encrypted DataChannel open' : 'Encrypted tunnel locked',
    peerVerified && dataChannelOpen ? `${verifiedFiles} SHA-256 integrity checks verified` : 'SHA-256 integrity standby',
  ];

  const cols = heights.map((count, idx) => ({
    count,
    tone: idx === peakIdx ? 'peak' : Math.abs(idx - peakIdx) === 1 ? 'lit' : '',
    tip: tips[idx],
  }));

  renderDotMatrixColumns(els.dotMatrixSecurity, cols);
}

function updateTransferStats() {
  updateSharedStatsCard();
}

function pctToSvgY(pct) {
  const clamped = Math.max(4, Math.min(100, Number(pct) || 0));
  return SVG_BASE_Y - (clamped / 100) * (SVG_BASE_Y - SVG_TOP_Y);
}

function renderStageBarHeights(yValues) {
  els.svgStages.forEach((group, idx) => {
    if (!group) return;
    const y = yValues[idx];
    const barH = Math.max(12, 210 - y);
    const yStr = y.toFixed(1);
    const hStr = barH.toFixed(1);
    const fillRect = group.querySelector('.stage-fill');
    const stripesRect = group.querySelector('.stage-stripes');
    const crownRect = group.querySelector('.stage-crown');
    const capRect = group.querySelector('.stage-cap');

    fillRect?.setAttribute('y', yStr);
    fillRect?.setAttribute('height', hStr);
    stripesRect?.setAttribute('y', yStr);
    stripesRect?.setAttribute('height', hStr);
    crownRect?.setAttribute('y', yStr);
    capRect?.setAttribute('y', (y - 10.5).toFixed(1));
  });

  els.svgBridges.forEach((bridge, idx) => {
    if (!bridge) return;
    const [x1, x2] = STAGE_BRIDGE_X[idx];
    const y1 = yValues[idx].toFixed(1);
    const y2 = yValues[idx + 1].toFixed(1);
    const poly = bridge.querySelector('.bridge-fill');
    poly?.setAttribute('points', `${x1},${y1} ${x2},${y2} ${x2},210 ${x1},210`);
  });
}

function stepStageHeightAnimation() {
  stageAnimFrame = null;
  let moved = false;
  for (let i = 0; i < 4; i += 1) {
    const diff = targetStageY[i] - animatedStageY[i];
    if (Math.abs(diff) <= 0.35) {
      animatedStageY[i] = targetStageY[i];
    } else {
      animatedStageY[i] += diff * 0.24;
      moved = true;
    }
  }
  renderStageBarHeights(animatedStageY);
  if (moved) {
    stageAnimFrame = window.requestAnimationFrame(stepStageHeightAnimation);
  }
}

function applySvgFunnelVisuals(stageStates, activeIndex) {
  // activeIndex: 1=room, 2=trust, 3=transfer (0=identity ready)
  const drawer = document.querySelector('.ice-drawer');
  if (drawer) {
    const bloomStops = ['14%', '38%', '63%', '87%'];
    drawer.style.setProperty('--bloom-x', bloomStops[activeIndex] || '38%');
  }

  els.svgColWashes.forEach((wash, idx) => {
    if (!wash) return;
    const pct = stageStates[idx]?.pct ?? 10;
    const isDone = stageStates[idx]?.done;
    const isActive = idx === activeIndex;
    if (isActive) {
      wash.setAttribute('fill', 'url(#colWash)');
      wash.setAttribute('opacity', '1');
    } else if (isDone || pct >= 50) {
      wash.setAttribute('fill', 'url(#doneColWash)');
      const intensity = isDone ? (pct >= 65 ? 0.92 : 0.78) : 0.62;
      wash.setAttribute('opacity', String(intensity));
    } else {
      wash.setAttribute('opacity', '0');
    }
  });

  els.svgStages.forEach((group, idx) => {
    if (!group) return;
    const pct = stageStates[idx]?.pct ?? 10;
    targetStageY[idx] = pctToSvgY(pct);

    const fillRect = group.querySelector('.stage-fill');
    const stripesRect = group.querySelector('.stage-stripes');
    const crownRect = group.querySelector('.stage-crown');
    const capRect = group.querySelector('.stage-cap');
    const isDone = stageStates[idx]?.done;
    const isActive = idx === activeIndex;

    if (isActive) {
      fillRect?.setAttribute('fill', 'url(#activeGloss)');
      stripesRect?.setAttribute('opacity', '0');
      crownRect?.setAttribute('opacity', '1');
      capRect?.setAttribute('fill', 'url(#capGloss)');
      capRect?.setAttribute('stroke', 'url(#capRim)');
      capRect?.setAttribute('stroke-width', '0.6');
      capRect?.setAttribute('filter', 'url(#capShadow)');
    } else if (isDone || pct >= 50) {
      fillRect?.setAttribute('fill', 'url(#blueFade)');
      stripesRect?.setAttribute('fill', 'url(#diagStripes)');
      stripesRect?.setAttribute('opacity', '1');
      crownRect?.setAttribute('opacity', '0.92');
      capRect?.setAttribute('fill', 'url(#capGloss)');
      capRect?.setAttribute('stroke', 'url(#capRim)');
      capRect?.setAttribute('stroke-width', '0.6');
      capRect?.setAttribute('filter', 'url(#capShadow)');
    } else {
      fillRect?.setAttribute('fill', 'url(#mutedFade)');
      stripesRect?.setAttribute('fill', 'url(#diagStripesMuted)');
      stripesRect?.setAttribute('opacity', '1');
      crownRect?.setAttribute('opacity', '0.25');
      capRect?.setAttribute('fill', '#d1d5db');
      capRect?.removeAttribute('stroke');
      capRect?.removeAttribute('filter');
    }
  });

  els.svgBridges.forEach((bridge, idx) => {
    if (!bridge) return;
    const fillPoly = bridge.querySelector('.bridge-fill');
    const leftPct = stageStates[idx]?.pct ?? 0;
    const rightPct = stageStates[idx + 1]?.pct ?? 0;
    if (idx < activeIndex && leftPct >= 40 && rightPct >= 25) {
      fillPoly?.setAttribute('fill', 'url(#bridgeSoftFade)');
    } else {
      fillPoly?.setAttribute('fill', 'url(#bridgeMutedFade)');
    }
  });

  if (REDUCED_MOTION) {
    for (let i = 0; i < 4; i += 1) animatedStageY[i] = targetStageY[i];
    renderStageBarHeights(animatedStageY);
  } else if (!stageAnimFrame) {
    stageAnimFrame = window.requestAnimationFrame(stepStageHeightAnimation);
  }
}

function computePipelineStages({ inRoom, remotePeer, peerVerified, dataChannelOpen, connectionState }) {
  const hasActiveTransfer = Array.from(transferRecords.values()).some(
    (tr) => tr.status === 'sending' || tr.status === 'receiving'
  );

  // Rhythmic ascending skyline: each verified layer steps higher (50% -> 67% -> 84% -> 100%)
  // while dynamically expanding/retracting with live room, SAS trust, and WebRTC link telemetry.

  // Stage 1 (Foundation Tier -> 50% ceiling)
  const keysPct = !sessionKeys ? 24 : !inRoom ? 42 : !remotePeer ? 47 : 50;
  const keysStat = !sessionKeys ? 'Init' : !inRoom ? 'Local' : !remotePeer ? 'Sealed' : peerVerified ? 'Ready' : 'Paired';
  const keysChip = !sessionKeys ? 'Init' : !inRoom ? 'P-256' : !remotePeer ? 'Token' : 'E2EE';

  // Stage 2 (Signaling Room Tier -> 67% ceiling)
  const roomPct = !inRoom ? 28 : !remotePeer ? 56 : 67;
  const roomStat = !inRoom ? 'Open' : !remotePeer ? 'Waiting' : 'Joined';
  const roomChip = !inRoom ? '0/2' : !remotePeer ? '1/2' : '2/2';

  // Stage 3 (Zero-Trust Identity Tier -> 84% ceiling)
  const trustPct = !inRoom || !remotePeer ? 22 : peerVerified ? 84 : 74;
  const trustStat = !inRoom || !remotePeer ? 'Waiting' : peerVerified ? 'Trusted' : 'Verify';
  const trustChip = !inRoom || !remotePeer ? 'Idle' : peerVerified ? 'Verified' : 'SAS';

  // Stage 4 (Direct Encrypted Tunnel Summit -> 100% apex)
  const pathStr = String(lastNatTelemetry.pathSummary || '').toLowerCase();
  const isRelayed = pathStr.includes('relay') || pathStr.includes('turn');
  const isConnecting =
    inRoom &&
    remotePeer &&
    !dataChannelOpen &&
    (connectionState === 'checking' ||
      connectionState === 'connecting' ||
      lastNatTelemetry.iceConnectionState === 'checking' ||
      lastNatTelemetry.connectionState === 'connecting');

  let tunnelPct = 18;
  let tunnelStat = 'Locked';
  let tunnelChip = 'Gate';
  if (inRoom && remotePeer) {
    if (dataChannelOpen && peerVerified) {
      if (hasActiveTransfer) {
        tunnelPct = 100;
        tunnelStat = 'Streaming';
        tunnelChip = lastNatTelemetry.rttMs !== null ? `${lastNatTelemetry.rttMs} ms` : 'Live';
      } else if (isRelayed) {
        tunnelPct = 90;
        tunnelStat = 'Relayed';
        tunnelChip = lastNatTelemetry.rttMs !== null ? `${lastNatTelemetry.rttMs} ms` : 'TURN';
      } else if (lastNatTelemetry.rttMs !== null && lastNatTelemetry.rttMs > 180) {
        tunnelPct = 94;
        tunnelStat = 'Direct';
        tunnelChip = `${lastNatTelemetry.rttMs} ms`;
      } else {
        tunnelPct = 100;
        tunnelStat = 'Direct';
        tunnelChip = lastNatTelemetry.rttMs !== null ? `${lastNatTelemetry.rttMs} ms` : 'P2P';
      }
    } else if (dataChannelOpen) {
      tunnelPct = 62;
      tunnelStat = 'Hold SAS';
      tunnelChip = 'Locked';
    } else if (isConnecting) {
      tunnelPct = 44;
      tunnelStat = 'Routing…';
      tunnelChip = 'ICE';
    } else {
      tunnelPct = 30;
      tunnelStat = 'Standby';
      tunnelChip = 'Gate';
    }
  }

  return [
    {
      pct: keysPct,
      stat: keysStat,
      chip: keysChip,
      done: Boolean(sessionKeys),
      tip: `ECDSA P-256 session keys: ${keysStat} (${keysChip})`,
    },
    {
      pct: roomPct,
      stat: roomStat,
      chip: roomChip,
      done: Boolean(inRoom && remotePeer),
      tip: `Private room occupancy: ${roomStat} (${roomChip})`,
    },
    {
      pct: trustPct,
      stat: trustStat,
      chip: trustChip,
      done: Boolean(peerVerified),
      tip: `Peer identity authentication: ${trustStat} (${trustChip})`,
    },
    {
      pct: tunnelPct,
      stat: tunnelStat,
      chip: tunnelChip,
      done: Boolean(peerVerified && dataChannelOpen),
      tip: `Direct encrypted WebRTC tunnel: ${tunnelStat} (${tunnelChip})`,
    },
  ];
}

function updateStepperAndGuidance({ inRoom, remotePeer, peerVerified, dataChannelOpen, connectionState = 'new' }) {
  const activeStageIndex = peerVerified && dataChannelOpen ? 3 : inRoom && remotePeer && !peerVerified ? 2 : 1;
  const stages = computePipelineStages({
    inRoom,
    remotePeer,
    peerVerified,
    dataChannelOpen,
    connectionState,
  });

  const cells = [els.stepIdentity, els.stepRoom, els.stepTrust, els.stepTransfer];
  const statEls = [els.statIdentity, els.statRoom, els.statVerify, els.statTunnel];
  const chipEls = [els.pctIdentity, els.pctRoom, els.pctVerify, els.pctTunnel];

  stages.forEach((stage, idx) => {
    const cell = cells[idx];
    if (cell) {
      cell.className =
        idx === activeStageIndex
          ? 'funnel-head-cell active'
          : stage.done
            ? 'funnel-head-cell done'
            : 'funnel-head-cell';
      cell.title = stage.tip;
    }
    if (statEls[idx]) statEls[idx].textContent = stage.stat;
    if (chipEls[idx]) chipEls[idx].textContent = stage.chip;
  });

  applySvgFunnelVisuals(stages, activeStageIndex);
  updateSharedStatsCard();
  updateSecurityStatsCard();

  if (!inRoom) {
    els.guidanceText.textContent = 'Create or join a room';
    if (els.guidanceBanner) els.guidanceBanner.className = 'toolbar-pill guidance-pill';
  } else if (!remotePeer) {
    els.guidanceText.textContent = 'Share invite link with peer';
    if (els.guidanceBanner) els.guidanceBanner.className = 'toolbar-pill guidance-pill warn';
  } else if (!peerVerified) {
    els.guidanceText.textContent = 'Confirm 6-digit match code';
    if (els.guidanceBanner) els.guidanceBanner.className = 'toolbar-pill guidance-pill warn';
  } else if (!dataChannelOpen) {
    els.guidanceText.textContent = 'Connecting directly…';
    if (els.guidanceBanner) els.guidanceBanner.className = 'toolbar-pill guidance-pill';
  } else {
    els.guidanceText.textContent = 'Private tunnel ready';
    if (els.guidanceBanner) els.guidanceBanner.className = 'toolbar-pill guidance-pill ok';
  }
}

function syncTransferClearButton() {
  if (!els.btnClearTransfers) return;
  const settledStatuses = new Set(['completed', 'rejected', 'failed', 'integrity_failed']);
  const hasSettled = Array.from(transferCards.keys()).some((id) =>
    settledStatuses.has(transferRecords.get(id)?.status)
  );
  els.btnClearTransfers.classList.toggle('hidden', !hasSettled);
}

function refreshOverviewPipeline() {
  updateStepperAndGuidance({
    inRoom: Boolean(activeRoomId),
    remotePeer: lastPeerState.remotePeer,
    peerVerified: lastPeerState.peerVerified,
    dataChannelOpen: lastPeerState.dataChannelOpen,
    connectionState: lastPeerState.connectionState,
  });
}

function renderSas(sasCode) {
  if (!sasCode) {
    els.sasDigits.textContent = '------';
    return;
  }
  const [digitsPart] = sasCode.split('·').map((s) => s.trim());
  els.sasDigits.textContent = digitsPart;
}

function renderTransfer(tr) {
  transferRecords.set(tr.id, tr);
  updateTransferStats();
  els.dropzone.classList.add('compact');

  let card = transferCards.get(tr.id);
  if (!card) {
    card = document.createElement('div');
    transferCards.set(tr.id, card);
    els.transfersList.prepend(card);
  }
  card.className = tr.status === 'pending_approval' ? 'transfer-item pending' : 'transfer-item';

  const isStreaming = tr.status === 'sending' || tr.status === 'receiving';
  const pct = tr.size > 0 ? Math.min(100, Math.round((tr.bytesTransferred / tr.size) * 100)) : 100;
  let speedStr = '';
  if (isStreaming && tr.startedAt > 0 && tr.bytesTransferred > 0) {
    const elapsedSec = Math.max(0.05, (performance.now() - tr.startedAt) / 1000);
    const mbps = tr.bytesTransferred / elapsedSec / (1024 * 1024);
    if (mbps >= 0.1) {
      speedStr = ` · ${mbps.toFixed(1)} MB/s`;
    }
  }

  const statePills = {
    awaiting_approval: 'Waiting',
    rejected: 'Declined',
    failed: 'Interrupted',
    integrity_failed: 'Check failed',
  };

  card.replaceChildren();

  const top = document.createElement('div');
  top.className = 'transfer-top';

  const title = document.createElement('div');
  title.className = 'transfer-title';
  title.title = `SHA-256: ${tr.sha256}`;

  const dirBadge = document.createElement('span');
  dirBadge.className = tr.direction === 'incoming' ? 'transfer-dir incoming' : 'transfer-dir';
  dirBadge.setAttribute('aria-hidden', 'true');
  dirBadge.textContent = tr.direction === 'outgoing' ? '↑' : '↓';

  const info = document.createElement('div');
  info.className = 'transfer-body';

  const strong = document.createElement('strong');
  strong.className = 'transfer-name';
  strong.textContent = tr.name;

  const meta = document.createElement('div');
  meta.className = 'transfer-meta muted tabular';
  meta.textContent = isStreaming
    ? `${formatBytes(tr.bytesTransferred)} / ${formatBytes(tr.size)}${speedStr}`
    : formatBytes(tr.size);

  info.append(strong, meta);
  title.append(dirBadge, info);

  const actions = document.createElement('div');
  actions.className = 'actions-row';

  if (tr.direction === 'incoming' && tr.status === 'pending_approval') {
    const btnAccept = document.createElement('button');
    btnAccept.className = 'btn tiny blue-pill';
    btnAccept.textContent = 'Accept';
    btnAccept.onclick = () => engine?.acceptIncomingFile(tr.id);

    const btnReject = document.createElement('button');
    btnReject.className = 'btn tiny danger-pill';
    btnReject.textContent = 'Decline';
    btnReject.onclick = () => engine?.rejectIncomingFile(tr.id);
    actions.append(btnAccept, btnReject);
  } else if (tr.status === 'completed' && tr.downloadUrl) {
    const link = document.createElement('a');
    link.href = tr.downloadUrl;
    link.download = tr.name;
    link.className = 'btn tiny dark-pill';
    link.textContent = 'Save File';
    actions.appendChild(link);
  } else if (tr.status === 'completed') {
    const check = document.createElement('span');
    check.className = 'transfer-check';
    check.title = 'SHA-256 verified';
    check.textContent = '✓';
    actions.appendChild(check);
  } else if (isStreaming) {
    const pctBadge = document.createElement('span');
    pctBadge.className = 'transfer-pct tabular';
    pctBadge.textContent = `${pct}%`;
    actions.appendChild(pctBadge);
  } else if (statePills[tr.status]) {
    const badge = document.createElement('span');
    badge.className = 'transfer-state-pill';
    badge.textContent = statePills[tr.status];
    actions.appendChild(badge);
  }

  top.append(title, actions);

  if (isStreaming) {
    const track = document.createElement('div');
    track.className = 'progress-track';
    const fill = document.createElement('div');
    fill.className = 'progress-fill';
    fill.style.width = `${pct}%`;
    track.appendChild(fill);
    card.append(top, track);
  } else {
    card.append(top);
  }

  syncTransferClearButton();
  refreshOverviewPipeline();
}

function updatePeerUi({ remotePeer, sasCode, peerVerified, dataChannelOpen, connectionState }) {
  lastPeerState = { remotePeer, sasCode, peerVerified, dataChannelOpen, connectionState };
  els.statVerifiedCount.textContent = peerVerified ? '1' : '0';

  if (!remotePeer) {
    els.ztaEmpty.classList.remove('hidden');
    els.ztaPeerDetails.classList.add('hidden');
    els.ztaStatusBadge.textContent = activeRoomId ? 'Waiting for peer' : 'Not paired';
    els.ztaStatusBadge.className = activeRoomId ? 'status-pill warn' : 'status-pill';
    els.sasCard.classList.remove('trusted');
  } else {
    els.ztaEmpty.classList.add('hidden');
    els.ztaPeerDetails.classList.remove('hidden');
    els.remoteName.textContent = remotePeer.displayName;
    els.remoteFp.textContent = `Key ${remotePeer.fingerprintSha256.slice(0, 6).toUpperCase()}`;
    els.remoteFp.title = `Full key fingerprint: ${formatShortFingerprint(remotePeer.fingerprintSha256)}`;
    renderSas(sasCode);
    els.sasCard.classList.toggle('trusted', peerVerified);

    if (peerVerified) {
      els.ztaStatusBadge.textContent = 'Verified';
      els.ztaStatusBadge.className = 'status-pill ok';
      els.btnTrustPeer.classList.add('hidden');
      els.btnRevokePeer.classList.remove('hidden');
    } else {
      els.ztaStatusBadge.textContent = 'Verify code';
      els.ztaStatusBadge.className = 'status-pill warn';
      els.btnTrustPeer.classList.remove('hidden');
      els.btnRevokePeer.classList.add('hidden');
    }
  }

  if (dataChannelOpen) {
    els.dcStatusBadge.textContent = 'Ready';
    els.dcStatusBadge.className = 'status-pill ok';
  } else {
    els.dcStatusBadge.textContent = connectionState === 'connecting' ? 'Connecting…' : 'Locked';
    els.dcStatusBadge.className = 'status-pill';
  }

  const unlocked = Boolean(remotePeer && peerVerified && dataChannelOpen);
  const segs = els.sasCard?.querySelectorAll('.mesh-segments span');
  if (segs?.length) {
    const litCount = unlocked ? 3 : remotePeer ? 2 : 1;
    segs.forEach((seg, idx) => seg.classList.toggle('active', idx < litCount));
  }
  els.fileInput.disabled = !unlocked;
  els.dropzone.classList.toggle('disabled', !unlocked);
  els.dropHint.textContent = unlocked
    ? 'Ready for encrypted transfer'
    : 'Confirm code to unlock';

  updateStepperAndGuidance({
    inRoom: Boolean(activeRoomId),
    remotePeer,
    peerVerified,
    dataChannelOpen,
    connectionState,
  });
}

function updateNatUi(telemetry) {
  lastNatTelemetry = telemetry;
  els.natRouteText.textContent = shortenPathSummary(telemetry.pathSummary);
  const stateLabels = {
    new: 'Waiting',
    checking: 'Connecting…',
    connecting: 'Connecting…',
    connected: 'Connected',
    completed: 'Connected',
    disconnected: 'Disconnected',
    failed: 'Connection failed',
    closed: 'Closed',
  };
  els.natState.textContent =
    stateLabels[telemetry.connectionState] || stateLabels[telemetry.iceConnectionState] || 'Waiting';
  els.natLocal.textContent = formatCandidateList(telemetry.localCandidateTypes);
  els.natRemote.textContent = formatCandidateList(telemetry.remoteCandidateTypes);
  els.natRtt.textContent = telemetry.rttMs !== null ? `${telemetry.rttMs} ms` : '—';

  const localPct = telemetry.localCandidateTypes.length ? Math.min(100, 50 + telemetry.localCandidateTypes.length * 25) : 35;
  const remotePct = telemetry.remoteCandidateTypes.length ? Math.min(100, 50 + telemetry.remoteCandidateTypes.length * 25) : 35;
  els.barLocalIce.style.width = `${localPct}%`;
  els.barRemoteIce.style.width = `${remotePct}%`;
  refreshOverviewPipeline();
}

function setLocalAliasBadge(alias) {
  const name = (alias || 'Peer').trim();
  els.localFp.textContent = name;
  if (els.avatarInner) {
    els.avatarInner.textContent = name.charAt(0).toUpperCase() || 'P';
  }
}

async function initIdentity() {
  sessionKeys = await createPeerSessionKeys(els.displayName.value);
  setLocalAliasBadge(els.displayName.value);
  els.localFp.title = `Session key fingerprint: ${formatShortFingerprint(sessionKeys.identity.fingerprintSha256)}`;
  addLog('zta', 'Session keys created locally');
  refreshOverviewPipeline();
}

async function startRoomEngine({ roomId, sessionToken, expiresAtUnix, iceServers, existingPeers, inviteSecret }) {
  activeRoomId = roomId;
  activeToken = sessionToken;
  activeExpiresAtUnix = expiresAtUnix || 0;

  els.roomStatusBadge.textContent = `Room ${roomId.slice(0, 4)}`;
  els.roomStatusBadge.className = 'toolbar-pill tabular ok';
  els.roomStatusBadge.title = `Private room ${roomId}`;
  els.btnHeaderCopy.title = `Copy invite link for ${roomId}`;
  els.lobbyView.classList.add('hidden');
  els.inviteBox.classList.remove('hidden');
  els.activeRoomId.textContent = roomId;

  const shareUrl = `${window.location.origin}${window.location.pathname}${window.location.search}#room=${encodeURIComponent(roomId)}&secret=${encodeURIComponent(inviteSecret || '')}`;
  els.shareUrlInput.value = shareUrl;
  els.btnRefreshIce.disabled = false;
  els.btnHeaderCopy.disabled = false;

  clearInterval(ttlTimer);
  updateTtlDisplay();
  ttlTimer = setInterval(updateTtlDisplay, 1000);
  refreshOverviewPipeline();

  engine = new WebGnzPeerEngine({
    grpcClient,
    sessionKeys,
    roomId,
    sessionToken,
    iceServers,
    onLog: addLog,
    onPeerState: updatePeerUi,
    onIceTelemetry: updateNatUi,
    onTransferUpdate: (tr) => {
      renderTransfer(tr);
      if (tr.direction === 'incoming' && tr.status === 'completed') {
        showToast(`Ready to save "${tr.name}"`, 'ok');
      }
    },
    onIncomingOffer: (tr) => {
      renderTransfer(tr);
      showToast(`Incoming file: "${tr.name}"`, 'warn');
    },
  });

  updatePeerUi({
    remotePeer: null,
    sasCode: '',
    peerVerified: false,
    dataChannelOpen: false,
    connectionState: 'new',
  });

  await engine.start(existingPeers);
}

els.tabCreate.addEventListener('click', () => setModeTab('create'));
els.tabJoin.addEventListener('click', () => setModeTab('join'));
els.btnTopActivity?.addEventListener('click', () => setTopNavView('audit'));
els.btnStatsTransfers?.addEventListener('click', () => setTopNavView('transfers'));
els.btnStatsSecurity?.addEventListener('click', () => {
  applyLogFilter('zta');
  setTopNavView('audit');
});

for (const btn of document.querySelectorAll('.nav-pill')) {
  btn.addEventListener('click', () => setTopNavView(btn.dataset.view));
}

for (const pill of document.querySelectorAll('.filter-pill')) {
  pill.addEventListener('click', () => applyLogFilter(pill.dataset.filter));
}

els.btnCreateRoom.addEventListener('click', async () => {
  try {
    const alias = els.displayName.value.trim() || 'Peer-Alpha';
    sessionKeys.identity.displayName = alias;
    setLocalAliasBadge(alias);
    const inviteSecret = randomHex(12);
    const roomPolicyHash = await sha256Hex(inviteSecret);
    const res = await grpcClient.createRoom({
      peer: sessionKeys.identity,
      roomPolicyHash,
      ttlSeconds: 1800,
    });
    isHost = true;
    addLog('grpc', `Created private room ${res.roomId}`);
    showToast('Private room created', 'ok');
    await startRoomEngine({
      roomId: res.roomId,
      sessionToken: res.sessionToken,
      expiresAtUnix: res.expiresAtUnix,
      iceServers: res.iceServers,
      existingPeers: [],
      inviteSecret,
    });
  } catch (err) {
    addLog('error', err.message);
    showToast(err.message, 'error');
  }
});

els.btnJoinRoom.addEventListener('click', async () => {
  try {
    const roomId = els.joinRoomId.value.trim().toUpperCase();
    const inviteSecret = els.joinSecret.value.trim();
    if (!roomId) throw new Error('Enter a room code');
    const alias = els.displayName.value.trim() || 'Peer-Beta';
    sessionKeys.identity.displayName = alias;
    setLocalAliasBadge(alias);

    const res = await grpcClient.joinRoom({
      roomId,
      inviteVerifier: inviteSecret,
      peer: sessionKeys.identity,
    });
    isHost = false;
    addLog('grpc', `Joined room ${res.roomId}`);
    showToast('Joined room', 'ok');
    await startRoomEngine({
      roomId: res.roomId,
      sessionToken: res.sessionToken,
      expiresAtUnix: res.expiresAtUnix,
      iceServers: res.iceServers,
      existingPeers: res.existingPeers,
      inviteSecret,
    });
  } catch (err) {
    addLog('error', err.message);
    showToast(err.message, 'error');
  }
});

async function copyWithFeedback(btn, text, msg) {
  await navigator.clipboard.writeText(text);
  if (btn) {
    const prev = btn.textContent;
    btn.textContent = '✓ Copied';
    setTimeout(() => {
      btn.textContent = prev;
    }, 1600);
  }
  addLog('info', msg);
  showToast('Copied to clipboard', 'ok');
}

els.btnCopyLink.addEventListener('click', () =>
  copyWithFeedback(els.btnCopyLink, els.shareUrlInput.value, 'Copied invite link')
);

els.btnHeaderCopy.addEventListener('click', async () => {
  await copyWithFeedback(null, els.shareUrlInput.value, 'Copied invite link');
  els.btnHeaderCopy.classList.add('copied');
  setTimeout(() => els.btnHeaderCopy.classList.remove('copied'), 1400);
});

els.btnCopyRoom.addEventListener('click', () =>
  copyWithFeedback(els.btnCopyRoom, activeRoomId, `Copied room code ${activeRoomId}`)
);

els.btnLeaveRoom.addEventListener('click', async () => {
  try {
    if (isHost && activeRoomId && activeToken) {
      await grpcClient.closeRoom({ roomId: activeRoomId }, activeToken);
      addLog('grpc', `Closed room ${activeRoomId}`);
    }
  } catch {
    // Ignore close errors if already expired
  }
  clearInterval(ttlTimer);
  engine?.destroy();
  engine = null;
  activeRoomId = '';
  activeToken = '';
  activeExpiresAtUnix = 0;
  isHost = false;

  els.inviteBox.classList.add('hidden');
  els.lobbyView.classList.remove('hidden');
  els.roomStatusBadge.textContent = 'Offline';
  els.roomStatusBadge.className = 'toolbar-pill tabular';
  els.btnRefreshIce.disabled = true;
  els.btnHeaderCopy.disabled = true;
  transferCards.clear();
  transferRecords.clear();
  els.transfersList.replaceChildren();
  els.dropzone.classList.remove('compact');
  syncTransferClearButton();
  updateTransferStats();
  updateTtlDisplay();
  updateNatUi({
    pathSummary: 'Idle',
    iceConnectionState: 'new',
    connectionState: 'closed',
    localCandidateTypes: [],
    remoteCandidateTypes: [],
    rttMs: null,
  });
  updatePeerUi({
    remotePeer: null,
    sasCode: '',
    peerVerified: false,
    dataChannelOpen: false,
    connectionState: 'closed',
  });
});

els.btnTrustPeer.addEventListener('click', () => {
  engine?.setPeerVerified(true);
  showToast('Peer confirmed — transfers unlocked', 'ok');
});

els.btnRevokePeer.addEventListener('click', () => {
  engine?.setPeerVerified(false);
  showToast('Transfers locked', 'warn');
});

els.btnRefreshIce.addEventListener('click', () =>
  engine?.refreshIce().then(() => showToast('Refreshed connection route', 'ok')).catch((e) => {
    addLog('error', e.message);
    showToast(e.message, 'error');
  })
);

els.btnClearLog.addEventListener('click', () => els.auditLog.replaceChildren());
els.btnClearTransfers?.addEventListener('click', () => {
  const settledStatuses = new Set(['completed', 'rejected', 'failed', 'integrity_failed']);
  for (const [id, card] of transferCards.entries()) {
    if (settledStatuses.has(transferRecords.get(id)?.status)) {
      card.remove();
      transferCards.delete(id);
    }
  }
  if (transferCards.size === 0) {
    els.dropzone.classList.remove('compact');
  }
  syncTransferClearButton();
});

async function handleFiles(fileList) {
  if (!engine) return;
  for (const file of fileList) {
    try {
      await engine.sendFile(file);
    } catch (err) {
      addLog('error', err.message);
      showToast(err.message, 'error');
    }
  }
}

els.fileInput.addEventListener('change', (e) => {
  if (e.target.files?.length) {
    handleFiles(e.target.files);
    e.target.value = '';
  }
});

els.dropzone.addEventListener('keydown', (e) => {
  if ((e.key === 'Enter' || e.key === ' ') && !els.dropzone.classList.contains('disabled')) {
    e.preventDefault();
    els.fileInput.click();
  }
});

els.dropzone.addEventListener('dragover', (e) => {
  e.preventDefault();
  if (!els.dropzone.classList.contains('disabled')) {
    els.dropzone.classList.add('dragover');
  }
});
els.dropzone.addEventListener('dragleave', () => els.dropzone.classList.remove('dragover'));
els.dropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  els.dropzone.classList.remove('dragover');
  if (!els.dropzone.classList.contains('disabled') && e.dataTransfer?.files?.length) {
    handleFiles(e.dataTransfer.files);
  }
});

function parseInviteFragment() {
  const hash = window.location.hash.replace(/^#/, '');
  if (!hash) return;
  const params = new URLSearchParams(hash);
  const room = params.get('room');
  const secret = params.get('secret');
  if (room) els.joinRoomId.value = room;
  if (secret) els.joinSecret.value = secret;
  if (room) {
    setModeTab('join');
    els.displayName.value = 'Peer-Beta';
    setLocalAliasBadge('Peer-Beta');
    addLog('zta', `Loaded invite for room ${room}`);
  }
}

parseInviteFragment();
initIdentity();
initPrismOptics();
