// ScreenBridge viewer UI. Talks only to the local viewer process over a
// same-origin WebSocket; holds no keys.
import { parseVideoMessage, RecVideoConfig, RecVideoFrame } from './proto.js';
import { StreamDecoder } from './decoder.js';

const $ = (id) => document.getElementById(id);
const el = {
  stage: $('stage'), device: $('device'), canvas: $('screen'), emptyTitle: $('empty-title'),
  emptyText: $('empty-text'), stats: $('stats'), conn: $('conn'), devices: $('devices'),
  noDevices: $('no-devices'), error: $('error'), settings: $('settings'), form: $('settings-form'),
  pcFp: $('pc-fp'), dialog: $('pair-dialog'), pairScan: $('pair-scan'), pairConfirm: $('pair-confirm'),
  pairQr: $('pair-qr'), pairName: $('pair-name'), pairFp: $('pair-fp'), pairResult: $('pair-result'),
  countdown: $('pair-countdown'), record: $('btn-record'), quality: $('quality'),
};

const QUALITY = {
  sharp: { maxDim: 1920, fps: 30, kbps: 6000 },
  balanced: { maxDim: 1280, fps: 30, kbps: 3000 },
  lean: { maxDim: 854, fps: 20, kbps: 1200 },
};

const state = { ws: null, devices: [], configs: {}, selected: null, rtt: {}, pairExpires: 0, recorder: null };

const decoder = new StreamDecoder(el.canvas, {
  onFirstFrame: () => setLive(true),
  requestKeyframe: () => requestKeyframe(),
});

function showError(msg) {
  el.error.textContent = msg;
  el.error.hidden = !msg;
}

function send(obj) {
  if (state.ws && state.ws.readyState === WebSocket.OPEN) state.ws.send(JSON.stringify(obj));
}

let lastKeyRequest = 0;
function requestKeyframe() {
  const now = performance.now();
  if (!state.selected || now - lastKeyRequest < 500) return;
  lastKeyRequest = now;
  send({ t: 'control', id: state.selected, control: { t: 'keyframe' } });
}

function setLive(live) {
  el.device.dataset.live = String(live);
}

// --- Login: exchange the one-time token from the URL fragment for a session
// secret. It lives in sessionStorage, which (unlike cookies) is isolated per
// origin including the port, so pages on other 127.0.0.1 ports cannot read it.
const SESSION_KEY = 'screenbridge.session';

async function login() {
  const m = location.hash.match(/^#t=([A-Za-z0-9_-]{20,})$/);
  history.replaceState(null, '', location.pathname); // never keep the token around
  if (!m) return;
  const r = await fetch('/api/session', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: m[1] }), credentials: 'omit',
  });
  if (!r.ok) {
    showError('Der Anmeldelink ist abgelaufen. Drücke im ScreenBridge-Fenster Enter für einen neuen.');
    return;
  }
  const { session } = await r.json();
  sessionStorage.setItem(SESSION_KEY, session);
}

function connect() {
  const session = sessionStorage.getItem(SESSION_KEY);
  const ws = new WebSocket(`ws://${location.host}/api/ws`);
  ws.binaryType = 'arraybuffer';
  state.ws = ws;
  let authed = false;
  ws.onopen = () => ws.send(JSON.stringify({ t: 'auth', session: session || '' }));
  ws.onclose = () => {
    decoder.stop();
    setLive(false);
    if (!authed) {
      sessionStorage.removeItem(SESSION_KEY);
      el.conn.textContent = 'Nicht angemeldet';
      el.emptyTitle.textContent = 'Nicht angemeldet';
      el.emptyText.textContent = 'Drücke im ScreenBridge-Konsolenfenster Enter, um den Viewer neu zu öffnen.';
      return;
    }
    el.conn.textContent = 'Verbindung zum Viewer-Dienst verloren, neuer Versuch …';
    setTimeout(connect, 1500);
  };
  ws.onmessage = (ev) => {
    if (!authed) {
      authed = true;
      el.conn.textContent = 'Verbunden mit dem Viewer-Dienst';
      showError('');
    }
    if (typeof ev.data === 'string') onJSON(JSON.parse(ev.data));
    else onVideo(new Uint8Array(ev.data));
  };
}

function onVideo(buf) {
  const m = parseVideoMessage(buf);
  if (!m) return;
  if (m.type === RecVideoConfig) state.configs[m.id] = m; // may arrive before the device list
  if (m.id !== state.selected) return;
  if (m.type === RecVideoConfig) {
    configureSelected();
  } else if (m.type === RecVideoFrame) {
    decoder.frame(m);
  }
}

function onJSON(m) {
  switch (m.t) {
    case 'settings': {
      el.form.relay.value = m.relay || '';
      el.form.pcName.value = m.pcName || '';
      el.form.token.placeholder = m.hasToken ? 'leer lassen = unverändert' : 'optional';
      el.pcFp.textContent = m.fingerprint;
      if (!m.relay) el.settings.open = true;
      break;
    }
    case 'devices':
      state.devices = m.devices || [];
      if (!state.devices.some((d) => d.id === state.selected)) {
        select(state.devices[0]?.id ?? null);
      }
      renderDevices();
      break;
    case 'status': {
      const d = state.devices.find((x) => x.id === m.id);
      if (d) d.status = m.status;
      if (m.id === state.selected && m.status.state !== 'connected') {
        decoder.stop();
        setLive(false);
      }
      renderDevices();
      break;
    }
    case 'pairingCode':
      el.pairQr.src = m.qr;
      state.pairExpires = m.expires;
      break;
    case 'pairing':
      onPairing(m);
      break;
    case 'error':
      showError(m.message);
      break;
  }
}

function configureSelected() {
  const cfg = state.configs[state.selected];
  if (cfg) decoder.configure(cfg).then(requestKeyframe).catch((e) => showError(e.message));
}

function select(id) {
  if (state.selected === id) return;
  state.selected = id;
  decoder.stop();
  setLive(false);
  renderDevices();
  configureSelected();
  requestKeyframe();
}

const STATE_TEXT = {
  offline: 'Relay nicht erreichbar',
  waiting: 'Bereit, keine Übertragung',
  connected: 'Überträgt',
};

function renderDevices() {
  el.devices.replaceChildren();
  el.noDevices.hidden = state.devices.length > 0;
  for (const d of state.devices) {
    const li = document.createElement('li');
    li.setAttribute('aria-selected', String(d.id === state.selected));
    li.tabIndex = 0;
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.dataset.state = d.status?.state || 'offline';
    const name = document.createElement('span');
    name.className = 'name';
    name.textContent = d.name; // textContent: names come from the phone
    const unpair = document.createElement('button');
    unpair.type = 'button';
    unpair.className = 'unpair';
    unpair.textContent = 'Entfernen';
    unpair.addEventListener('click', (e) => {
      e.stopPropagation();
      if (confirm(`„${d.name}“ entkoppeln? Das iPhone kann danach keine Verbindung mehr aufbauen.`)) {
        send({ t: 'unpair', id: d.id });
      }
    });
    const meta = document.createElement('span');
    meta.className = 'meta';
    const st = d.status || {};
    const parts = [STATE_TEXT[st.state] || STATE_TEXT.offline];
    if (st.model) parts.push(st.model);
    const fp = document.createElement('span');
    fp.className = 'fp';
    fp.textContent = d.fingerprint;
    meta.append(`${parts.join(', ')}, `, fp);
    li.append(dot, name, unpair, meta);
    li.addEventListener('click', () => select(d.id));
    li.addEventListener('keydown', (e) => { if (e.key === 'Enter') select(d.id); });
    el.devices.append(li);
    if (d.id === state.selected) state.rtt = st.rttMs || 0;
  }
}

// --- Pairing dialog
let countdownTimer = 0;
function openPairing() {
  el.pairScan.hidden = false;
  el.pairConfirm.hidden = true;
  el.pairResult.textContent = '';
  el.pairQr.removeAttribute('src');
  el.dialog.showModal();
  send({ t: 'pair' });
  clearInterval(countdownTimer);
  countdownTimer = setInterval(() => {
    const left = Math.max(0, Math.round((state.pairExpires - Date.now()) / 1000));
    el.countdown.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
  }, 500);
}

function onPairing(m) {
  switch (m.state) {
    case 'confirm':
      el.pairScan.hidden = true;
      el.pairConfirm.hidden = false;
      el.pairName.textContent = m.deviceName;
      el.pairFp.textContent = m.fingerprint;
      break;
    case 'done':
      el.pairConfirm.hidden = true;
      el.pairResult.textContent = `„${m.deviceName}“ ist gekoppelt.`;
      clearInterval(countdownTimer);
      break;
    case 'rejected':
      el.pairConfirm.hidden = true;
      el.pairResult.textContent = 'Kopplung abgelehnt.';
      break;
    case 'expired':
      el.pairScan.hidden = true;
      el.pairResult.textContent = 'Der Code ist abgelaufen. Schließe den Dialog und starte die Kopplung neu.';
      break;
    case 'failed':
      el.pairResult.textContent = `Kopplung fehlgeschlagen: ${m.error}`;
      break;
  }
}

$('btn-pair').addEventListener('click', openPairing);
$('pair-accept').addEventListener('click', () => send({ t: 'confirm', accept: true }));
$('pair-reject').addEventListener('click', () => send({ t: 'confirm', accept: false }));
$('pair-close').addEventListener('click', () => el.dialog.close());
el.dialog.addEventListener('close', () => {
  clearInterval(countdownTimer);
  if (!el.pairResult.textContent) send({ t: 'cancelPair' });
});

el.form.addEventListener('submit', (e) => {
  e.preventDefault();
  const f = el.form;
  send({ t: 'configure', relay: f.relay.value.trim(), pcName: f.pcName.value.trim(), token: f.token.value ? f.token.value : null });
  f.token.value = '';
});

// --- Toolbar
function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
const stamp = () => new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);

$('btn-fullscreen').addEventListener('click', () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else el.stage.requestFullscreen();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'f' && !e.target.closest('input, select, textarea, dialog')) $('btn-fullscreen').click();
});
$('btn-screenshot').addEventListener('click', () => {
  el.canvas.toBlob((b) => b && download(b, `iphone-${stamp()}.png`), 'image/png');
});
el.record.addEventListener('click', () => {
  if (state.recorder) {
    state.recorder.stop();
    return;
  }
  const mime = ['video/webm;codecs=vp9', 'video/webm;codecs=vp8', 'video/webm'].find((t) => MediaRecorder.isTypeSupported(t));
  const rec = new MediaRecorder(el.canvas.captureStream(30), { mimeType: mime, videoBitsPerSecond: 8_000_000 });
  const chunks = [];
  rec.ondataavailable = (e) => e.data.size && chunks.push(e.data);
  rec.onstop = () => {
    download(new Blob(chunks, { type: 'video/webm' }), `iphone-${stamp()}.webm`);
    state.recorder = null;
    el.record.setAttribute('aria-pressed', 'false');
    el.record.textContent = 'Aufnehmen';
    el.device.dataset.recording = 'false';
  };
  rec.start(1000);
  state.recorder = rec;
  el.record.setAttribute('aria-pressed', 'true');
  el.record.textContent = 'Aufnahme beenden';
  el.device.dataset.recording = 'true';
});
el.quality.addEventListener('change', () => {
  if (state.selected) send({ t: 'control', id: state.selected, control: { t: 'quality', ...QUALITY[el.quality.value] } });
});
$('btn-keyframe').addEventListener('click', () => { lastKeyRequest = 0; requestKeyframe(); });

// --- Stats, once per second
setInterval(() => {
  const s = decoder.takeStats();
  if (el.device.dataset.live !== 'true') {
    el.stats.textContent = '';
    return;
  }
  const rtt = state.rtt ? `, ${Math.round(state.rtt)} ms Laufzeit` : '';
  el.stats.textContent = `${s.frames} fps, ${(s.bytes * 8 / 1e6).toFixed(1)} Mbit/s${rtt}`;
}, 1000);

if (!StreamDecoder.supported()) {
  el.emptyTitle.textContent = 'Browser zu alt';
  el.emptyText.textContent = 'Dieser Browser kann kein H.264 mit WebCodecs dekodieren. Verwende Microsoft Edge oder Chrome.';
} else {
  login().finally(connect);
}
