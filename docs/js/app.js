// FirmaPDF web — controlador de la interfaz.

import { openPdf, pageSize, renderPage, textInZone, readZone } from './pdfview.js';
import { MM, stampLines, drawStamp, fitImage, CanvasPainter } from './stamp.js';
import { getMetrics, loadPdf, buildDocument, chunkPages, PdfError } from './pdf-ops.js';
import { sanitizeName, applyPattern, applyTemplate, stripPdfExt, uniqueNames } from './naming.js';
import { SignaturePad, imageToPng } from './signature-pad.js';
import { signWithAutoFirma, AutoFirmaError, isMobile } from './autofirma.js';
import { canPickFolder, downloadBlob, pdfBlob, downloadZip, saveToFolder } from './output.js';

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const STORE_KEY = 'firmapdf:datos';

// ── Estado ────────────────────────────────────────────────────────────────

const S = {
  mode: 'single',
  files: [],          // {file, name, stem, size}
  ref: 0,             // archivo mostrado en la mesa
  page: 0,            // página mostrada (absoluta)
  numPages: 0,        // páginas del archivo mostrado
  ppd: 1,
  split: false,
  sigtype: 'digital', // 'digital' | 'drawn' | 'image' | 'none'
  pos: 'inferior',
  stampZone: null,    // {x0,y0,x1,y1,page}  page: número relativo o 'last'
  sigZone: null,
  drawn: null,        // {bytes,width,height,bitmap}
  image: null,
  names: { on: false, zone: null, pattern: '', template: '{nombre}' },
  drawingNameZone: false,
  busy: false,
  results: null,
};

const pdfCache = new Map(); // fileIdx -> Promise<pdfjs doc>
const textCache = new Map();
let metrics = null;

// El modo no se elige: se deduce de los archivos, del interruptor de separar y de la firma
function syncMode() {
  if (S.files.length > 1) S.mode = 'multi';
  else if (S.split) S.mode = S.sigtype === 'none' ? 'separate' : 'split';
  else S.mode = 'single';
}
const isSplit = () => S.mode === 'split' || S.mode === 'separate';
const signs = () => S.sigtype !== 'none';
const fmtSize = (b) => (b < 1024 * 1024 ? `${Math.max(1, Math.round(b / 1024))} KB` : `${(b / 1024 / 1024).toLocaleString('es', { maximumFractionDigits: 1 })} MB`);
const plural = (n, one, many) => `${n.toLocaleString('es')} ${n === 1 ? one : many}`;

// ── Archivos ──────────────────────────────────────────────────────────────

function pdfFor(idx) {
  if (!pdfCache.has(idx)) {
    const p = (async () => {
      const f = S.files[idx];
      const bytes = new Uint8Array(await f.file.arrayBuffer());
      try {
        return await openPdf(bytes);
      } catch (e) {
        if (e?.name === 'PasswordException') throw new PdfError(`«${f.name}» está protegido con contraseña. Quita la protección y vuelve a intentarlo.`);
        throw new PdfError(`«${f.name}» no se puede abrir. Puede que esté dañado o que no sea un PDF.`);
      }
    })();
    pdfCache.set(idx, p);
    p.catch(() => pdfCache.delete(idx));
    // Se mantienen pocos documentos abiertos a la vez
    if (pdfCache.size > 4) {
      for (const [k, v] of pdfCache) {
        if (k !== idx && k !== S.ref) {
          v.then((d) => d.loadingTask.destroy()).catch(() => {});
          pdfCache.delete(k);
          break;
        }
      }
    }
  }
  return pdfCache.get(idx);
}

function resetFiles() {
  for (const p of pdfCache.values()) p.then((d) => d.loadingTask.destroy()).catch(() => {});
  pdfCache.clear();
  textCache.clear();
  S.files = [];
  S.ref = 0;
  S.page = 0;
  S.numPages = 0;
  S.names.zone = null;
}

const isPdf = (f) => /\.pdf$/i.test(f.name) || f.type === 'application/pdf';

async function setFiles(list) {
  let pdfs = list.filter(isPdf);
  if (!pdfs.length) {
    showError('No hay ningún PDF', 'Elige uno o varios archivos con extensión .pdf.');
    return;
  }
  pdfs.sort((a, b) => (a.webkitRelativePath || a.name).localeCompare(b.webkitRelativePath || b.name, 'es', { numeric: true }));

  resetFiles();
  S.files = pdfs.map((file) => ({ file, name: file.name, stem: stripPdfExt(file.name), size: file.size }));
  syncMode();
  refreshAll(); // la cabecera cambia en el acto; la página se pinta al terminar de abrirse

  try {
    if (S.files.length === 1) {
      // Comprobación temprana: así el aviso llega antes de configurar nada
      await loadPdf(new Uint8Array(await pdfs[0].arrayBuffer()), `«${pdfs[0].name}»`);
    }
    await showFile(0, { landing: true });
  } catch (e) {
    resetFiles();
    refreshAll();
    showError('No se puede usar este PDF', e.message);
    return;
  }
  refreshAll();
}

async function showFile(idx, { landing = false } = {}) {
  S.ref = idx;
  const pdf = await pdfFor(idx);
  S.numPages = pdf.numPages;
  S.page = Math.min(S.page, S.numPages - 1);
  await renderDesk({ landing });
}

// ── Zonas ─────────────────────────────────────────────────────────────────

/** Página relativa (dentro de cada documento de salida) de una página absoluta del archivo de referencia. */
function relOf(abs) {
  return isSplit() ? abs % S.ppd : abs;
}
function lastRelOf(abs) {
  if (!isSplit()) return S.numPages - 1;
  const start = abs - (abs % S.ppd);
  return Math.min(S.ppd, S.numPages - start) - 1;
}
function zoneOnPage(zone, abs) {
  if (!zone) return false;
  return zone.page === 'last' ? relOf(abs) === lastRelOf(abs) : zone.page === relOf(abs);
}
function resolvePage(p, n) {
  const r = p === 'last' ? n - 1 : p;
  return r >= 0 && r < n ? r : null;
}
function pageForZoneLabel(zone) {
  if (zone.page === 'last') return isSplit() && S.ppd > 1 ? 'última página de cada documento' : 'última página';
  if (isSplit()) return S.ppd > 1 ? `página ${zone.page + 1} de cada documento` : 'cada documento';
  return `página ${zone.page + 1}`;
}

async function currentSize() {
  const pdf = await pdfFor(S.ref);
  const page = await pdf.getPage(S.page + 1);
  return pageSize(page);
}

function defaultZone(W, H, kind) {
  const w = kind === 'stamp' ? Math.min(78 * MM, W * 0.6) : Math.min(58 * MM, W * 0.45);
  const h = kind === 'stamp' ? Math.min(30 * MM, H * 0.2) : Math.min(24 * MM, H * 0.15);
  const mx = Math.min(18 * MM, W * 0.08);
  const my = Math.min(22 * MM, H * 0.08);
  return { x0: W - mx - w, y0: H - my - h, x1: W - mx, y1: H - my, page: 'last' };
}

async function ensureDefaultZones() {
  if (!S.files.length) return;
  const { W, H } = await currentSize();
  if (S.sigtype === 'digital' && S.pos === 'zona' && !S.stampZone) S.stampZone = defaultZone(W, H, 'stamp');
  if ((S.sigtype === 'drawn' || S.sigtype === 'image') && !S.sigZone) S.sigZone = defaultZone(W, H, 'sig');
}

/** Lleva la mesa a la página donde está la zona, si no se está viendo ya. */
async function revealZone(zone) {
  if (!zone || !S.files.length || zoneOnPage(zone, S.page)) return;
  if (zone.page === 'last') {
    S.page = isSplit() ? Math.min(S.ppd, S.numPages) - 1 : S.numPages - 1;
  } else {
    S.page = Math.min(zone.page, S.numPages - 1);
  }
  await renderDesk();
}

// ── Mesa ──────────────────────────────────────────────────────────────────

const desk = {
  sheet: $('#sheet'),
  pageCanvas: $('#page-canvas'),
  overlay: $('#overlay-canvas'),
  zones: $('#zones'),
  stage: $('#stage'),
  k: 1,          // px css por punto
  W: 0,
  H: 0,
  token: 0,
  renderTask: null,
};

async function renderDesk({ landing = false } = {}) {
  const has = S.files.length > 0;
  $('#desk-empty').hidden = has;
  desk.sheet.hidden = !has;
  $('#desk-bar').hidden = !has;
  if (!has) { hideTip(); return; }
  if (!S.numPages) { desk.sheet.hidden = true; $('#desk-bar').hidden = true; return; } // aún abriéndose

  const token = ++desk.token;
  const pdf = await pdfFor(S.ref);
  const page = await pdf.getPage(S.page + 1);
  if (token !== desk.token) return;
  const { W, H } = pageSize(page);
  const st = getComputedStyle(desk.stage);
  const availW = desk.stage.clientWidth - parseFloat(st.paddingLeft) - parseFloat(st.paddingRight);
  const availH = desk.stage.clientHeight - parseFloat(st.paddingTop) - parseFloat(st.paddingBottom);
  const narrow = window.matchMedia('(max-width: 860px)').matches;
  let cssW = narrow ? availW : Math.min(availW, (availH * W) / H);
  cssW = Math.max(200, Math.floor(cssW));
  desk.k = cssW / W;
  desk.W = W;
  desk.H = H;

  try { desk.renderTask?.cancel(); } catch { /* nada */ }
  const off = document.createElement('canvas');
  const p = renderPage(page, off, cssW);
  desk.renderTask = null;
  try {
    await p;
  } catch (e) {
    if (e?.name === 'RenderingCancelledException') return;
    throw e;
  }
  if (token !== desk.token) return;
  // Intercambio sin parpadeo
  desk.pageCanvas.width = off.width;
  desk.pageCanvas.height = off.height;
  desk.pageCanvas.style.width = off.style.width;
  desk.pageCanvas.style.height = off.style.height;
  desk.pageCanvas.getContext('2d').drawImage(off, 0, 0);
  desk.sheet.style.width = off.style.width;
  desk.sheet.style.height = off.style.height;

  if (landing) {
    desk.sheet.classList.remove('is-landing');
    void desk.sheet.offsetWidth;
    desk.sheet.classList.add('is-landing');
  }
  updatePager();
  drawOverlay();
  layoutZones();
  updateTip();
}

function updatePager() {
  const n = S.numPages;
  $('#page-label').textContent = `Página ${S.page + 1} de ${n}`;
  $('#prev').disabled = S.page <= 0;
  $('#next').disabled = S.page >= n - 1;
  let ctx = '';
  if (isSplit() && n > 0) {
    const docs = Math.ceil(n / S.ppd);
    const di = Math.floor(S.page / S.ppd);
    ctx = S.ppd > 1
      ? `Documento ${di + 1} de ${docs} · su página ${relOf(S.page) + 1} de ${lastRelOf(S.page) + 1}`
      : `Documento ${di + 1} de ${docs}`;
  } else if (S.mode === 'single') {
    ctx = signs() ? 'Vista previa: así quedará el documento' : '';
  }
  $('#desk-context').textContent = ctx;
  const multi = S.mode === 'multi' && S.files.length > 0;
  $('#desk-file-wrap').hidden = !multi;
  if (multi) {
    const sel = $('#desk-file');
    if (sel.options.length !== S.files.length) {
      sel.replaceChildren(...S.files.map((f, i) => new Option(f.webkitRelativePath || f.name, i)));
    }
    sel.value = String(S.ref);
  }
}

function drawOverlay() {
  const c = desk.overlay;
  const dpr = Math.min(window.devicePixelRatio || 1, 3);
  const cssW = desk.W * desk.k;
  const cssH = desk.H * desk.k;
  c.width = Math.round(cssW * dpr);
  c.height = Math.round(cssH * dpr);
  c.style.width = `${cssW}px`;
  c.style.height = `${cssH}px`;
  const ctx = c.getContext('2d');
  ctx.clearRect(0, 0, c.width, c.height);
  if (!signs() || !metrics) return;
  const s = desk.k * dpr;
  ctx.setTransform(s, 0, 0, -s, 0, desk.H * s);
  const painter = new CanvasPainter(ctx, metrics);

  if (S.sigtype === 'digital') {
    const lines = stampLines(stampData());
    if (S.pos !== 'zona') {
      drawStamp(painter, desk.W, desk.H, lines, S.pos);
    } else if (S.stampZone && zoneOnPage(S.stampZone, S.page)) {
      drawStamp(painter, desk.W, desk.H, lines, 'zona', S.stampZone);
    }
  } else {
    const img = S.sigtype === 'drawn' ? S.drawn : S.image;
    if (img && S.sigZone && zoneOnPage(S.sigZone, S.page)) {
      const r = fitImage(S.sigZone, desk.H, img.width, img.height);
      if (r) painter.image(img.bitmap, r.x, r.y, r.w, r.h);
    }
  }
}

function stampData() {
  return {
    firmante: $('#firmante').value.trim() || 'Nombre del firmante',
    cargo: $('#cargo').value.trim(),
    centro: $('#centro').value.trim(),
  };
}

// Zonas interactivas ------------------------------------------------------

function activeZones() {
  const list = [];
  if (signs() && S.sigtype === 'digital' && S.pos === 'zona' && S.stampZone) {
    list.push({ key: 'stampZone', cls: 'zone-stamp', tag: 'Sello' });
  }
  if (signs() && S.sigtype !== 'digital' && S.sigZone) {
    list.push({ key: 'sigZone', cls: 'zone-sig', tag: 'Firma' });
  }
  if (S.names.on && S.names.zone) {
    list.push({ key: 'nameZone', cls: 'zone-name', tag: 'Nombre' });
  }
  return list;
}

function getZone(key) { return key === 'nameZone' ? S.names.zone : S[key]; }
function setZone(key, z) { if (key === 'nameZone') S.names.zone = z; else S[key] = z; }

function layoutZones() {
  const layer = desk.zones;
  const keep = new Set();
  for (const def of activeZones()) {
    const z = getZone(def.key);
    keep.add(def.key);
    let el = layer.querySelector(`[data-key="${def.key}"]`);
    if (!el) {
      el = document.createElement('div');
      el.className = `zone ${def.cls}`;
      el.dataset.key = def.key;
      el.tabIndex = 0;
      el.setAttribute('role', 'button');
      el.innerHTML = '<span class="zone-tag"></span><span class="handle" data-h="nw"></span><span class="handle" data-h="ne"></span><span class="handle" data-h="sw"></span><span class="handle" data-h="se"></span>';
      bindZone(el);
      layer.appendChild(el);
    }
    const on = zoneOnPage(z, S.page);
    el.classList.toggle('is-ghost', !on);
    el.style.left = `${z.x0 * desk.k}px`;
    el.style.top = `${z.y0 * desk.k}px`;
    el.style.width = `${(z.x1 - z.x0) * desk.k}px`;
    el.style.height = `${(z.y1 - z.y0) * desk.k}px`;
    const where = pageForZoneLabel(z);
    el.querySelector('.zone-tag').textContent = on ? def.tag : `${def.tag} en la ${where} · arrastra para traerlo aquí`;
    el.setAttribute('aria-label', `${def.tag}, ${where}. Arrastra para mover; flechas para ajustar.`);
  }
  for (const el of $$('.zone', layer)) if (!keep.has(el.dataset.key)) el.remove();
}

function clampZone(z) {
  const minW = 12;
  const minH = 8;
  let { x0, y0, x1, y1 } = z;
  if (x1 - x0 < minW) x1 = x0 + minW;
  if (y1 - y0 < minH) y1 = y0 + minH;
  const w = x1 - x0;
  const h = y1 - y0;
  if (x0 < 0) { x0 = 0; x1 = w; }
  if (y0 < 0) { y0 = 0; y1 = h; }
  if (x1 > desk.W) { x1 = desk.W; x0 = Math.max(0, desk.W - w); }
  if (y1 > desk.H) { y1 = desk.H; y0 = Math.max(0, desk.H - h); }
  return { ...z, x0, y0, x1, y1 };
}

function pageAssignment(key) {
  // Al soltar una zona en la página visible, pasa a pertenecer a esa página.
  // Las firmas en la última página siguen la última página de cada documento.
  if (key !== 'nameZone' && relOf(S.page) === lastRelOf(S.page)) return 'last';
  return relOf(S.page);
}

function bindZone(el) {
  const key = el.dataset.key;
  el.addEventListener('pointerdown', (e) => {
    if (e.button !== 0 || S.drawingNameZone) return;
    e.preventDefault();
    e.stopPropagation();
    el.focus({ preventScroll: true });
    const start = { ...getZone(key) };
    const handle = e.target.closest('.handle')?.dataset.h;
    const sx = e.clientX;
    const sy = e.clientY;
    const wasGhost = el.classList.contains('is-ghost');
    el.classList.add('is-active');
    el.setPointerCapture(e.pointerId);
    let moved = false;

    const move = (ev) => {
      const dx = (ev.clientX - sx) / desk.k;
      const dy = (ev.clientY - sy) / desk.k;
      if (Math.abs(dx) + Math.abs(dy) > 0.5) moved = true;
      let z = { ...start };
      if (!handle) {
        z.x0 += dx; z.x1 += dx; z.y0 += dy; z.y1 += dy;
      } else {
        if (handle.includes('w')) z.x0 = Math.min(start.x0 + dx, start.x1 - 12);
        if (handle.includes('e')) z.x1 = Math.max(start.x1 + dx, start.x0 + 12);
        if (handle.includes('n')) z.y0 = Math.min(start.y0 + dy, start.y1 - 8);
        if (handle.includes('s')) z.y1 = Math.max(start.y1 + dy, start.y0 + 8);
      }
      z = clampZone(z);
      if (wasGhost || moved) z.page = pageAssignment(key);
      setZone(key, z);
      drawOverlay();
      layoutZones();
    };
    const up = () => {
      el.classList.remove('is-active');
      el.removeEventListener('pointermove', move);
      el.removeEventListener('pointerup', up);
      el.removeEventListener('pointercancel', up);
      if (wasGhost && !moved) {
        const z = getZone(key);
        setZone(key, { ...z, page: pageAssignment(key) });
        drawOverlay();
        layoutZones();
      }
      zoneChanged(key);
    };
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', up);
    el.addEventListener('pointercancel', up);
  });

  el.addEventListener('keydown', (e) => {
    const step = e.shiftKey ? 10 : 1;
    const d = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] }[e.key];
    if (!d) return;
    e.preventDefault();
    const z = getZone(key);
    const nz = e.altKey
      ? clampZone({ ...z, x1: z.x1 + d[0], y1: z.y1 + d[1] })
      : clampZone({ ...z, x0: z.x0 + d[0], x1: z.x1 + d[0], y0: z.y0 + d[1], y1: z.y1 + d[1] });
    if (!zoneOnPage(z, S.page)) nz.page = pageAssignment(key);
    setZone(key, nz);
    drawOverlay();
    layoutZones();
    clearTimeout(el._kt);
    el._kt = setTimeout(() => zoneChanged(key), 350);
  });
}

function zoneChanged(key) {
  if (key === 'nameZone') readNameZone();
  refreshSummary();
}

// Dibujo de la zona del nombre -------------------------------------------

function armNameZone(on) {
  S.drawingNameZone = on;
  desk.sheet.classList.toggle('is-drawing', on);
  $('#name-zone-btn').setAttribute('aria-pressed', String(on));
  updateTip();
}

desk.zones.addEventListener('pointerdown', (e) => {
  if (!S.drawingNameZone || e.button !== 0) return;
  e.preventDefault();
  const rect = desk.zones.getBoundingClientRect();
  const x = (e.clientX - rect.left) / desk.k;
  const y = (e.clientY - rect.top) / desk.k;
  const draft = document.createElement('div');
  draft.className = 'draft';
  desk.zones.appendChild(draft);
  desk.zones.setPointerCapture(e.pointerId);
  let z = { x0: x, y0: y, x1: x, y1: y };
  const place = () => {
    draft.style.left = `${Math.min(z.x0, z.x1) * desk.k}px`;
    draft.style.top = `${Math.min(z.y0, z.y1) * desk.k}px`;
    draft.style.width = `${Math.abs(z.x1 - z.x0) * desk.k}px`;
    draft.style.height = `${Math.abs(z.y1 - z.y0) * desk.k}px`;
  };
  const move = (ev) => {
    z.x1 = Math.max(0, Math.min(desk.W, (ev.clientX - rect.left) / desk.k));
    z.y1 = Math.max(0, Math.min(desk.H, (ev.clientY - rect.top) / desk.k));
    place();
  };
  const up = () => {
    desk.zones.removeEventListener('pointermove', move);
    desk.zones.removeEventListener('pointerup', up);
    draft.remove();
    const nz = { x0: Math.min(z.x0, z.x1), y0: Math.min(z.y0, z.y1), x1: Math.max(z.x0, z.x1), y1: Math.max(z.y0, z.y1) };
    if (nz.x1 - nz.x0 < 6 || nz.y1 - nz.y0 < 4) return; // clic sin arrastre: se sigue esperando
    S.names.zone = { ...nz, page: relOf(S.page) };
    armNameZone(false);
    layoutZones();
    readNameZone();
    refreshNamesUI();
  };
  desk.zones.addEventListener('pointermove', move);
  desk.zones.addEventListener('pointerup', up);
});

// Avisos sobre la mesa -----------------------------------------------------

function showTip(html, action) {
  const tip = $('#desk-tip');
  tip.innerHTML = '';
  const p = document.createElement('span');
  p.textContent = html;
  tip.appendChild(p);
  if (action) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-quiet btn-sm';
    b.textContent = action.label;
    b.addEventListener('click', action.fn);
    tip.appendChild(b);
  }
  tip.hidden = false;
}
function hideTip() { $('#desk-tip').hidden = true; }

function updateTip() {
  if (!S.files.length) return hideTip();
  if (S.drawingNameZone) {
    return showTip('Arrastra sobre la página para marcar dónde está el nombre.', { label: 'Cancelar', fn: () => armNameZone(false) });
  }
  if (signs() && S.sigtype === 'drawn' && !S.drawn) {
    return showTip('Dibuja tu firma en el panel de la izquierda. Aparecerá aquí, en el recuadro.');
  }
  if (signs() && S.sigtype === 'image' && !S.image) {
    return showTip('Elige la imagen de tu firma en el panel de la izquierda.');
  }
  hideTip();
}

// ── Nombres ───────────────────────────────────────────────────────────────

async function textOf(fileIdx, pageAbs, zone, onOcrStart) {
  const key = `${fileIdx}:${pageAbs}:${zone ? [zone.x0, zone.y0, zone.x1, zone.y1].map((v) => v.toFixed(1)).join(',') : 'all'}`;
  if (textCache.has(key)) return textCache.get(key);
  const p = (async () => {
    const pdf = await pdfFor(fileIdx);
    const page = await pdf.getPage(pageAbs + 1);
    if (!zone) return { text: await textInZone(page, null), ocr: false };
    return readZone(page, zone, {
      onOcr: (m) => { if (m?.status === 'start') onOcrStart?.(); },
    });
  })();
  textCache.set(key, p);
  p.catch(() => textCache.delete(key));
  return p;
}

function ocrNotice() {
  const el = $('#zone-read');
  el.hidden = false;
  el.classList.remove('is-empty');
  el.textContent = 'Reconociendo el texto de la imagen (OCR)…';
}

function extractName(raw) {
  let t = raw;
  if (S.names.pattern.trim()) t = applyPattern(raw, S.names.pattern.trim());
  return t ? sanitizeName(t) || null : null;
}

async function readNameZone() {
  const z = S.names.zone;
  const el = $('#zone-read');
  if (!z || !S.files.length) { el.hidden = true; return; }
  const pageAbs = isSplit() ? Math.floor(S.page / S.ppd) * S.ppd + Math.min(z.page, S.ppd - 1) : Math.min(z.page, S.numPages - 1);
  try {
    const { text, ocr } = await textOf(S.ref, pageAbs, z, ocrNotice);
    if (S.names.zone !== z) return; // la zona cambió mientras se leía
    el.hidden = false;
    const one = text.replace(/\s+/g, ' ').trim();
    el.classList.toggle('is-empty', !one);
    el.textContent = one ? `${ocr ? 'Texto reconocido' : 'Texto de la zona'}: «${one.length > 90 ? `${one.slice(0, 90)}…` : one}»` : 'No se ha encontrado texto en esa zona. Prueba a marcar un recuadro algo más grande.';
  } catch (e) {
    el.hidden = false;
    el.classList.add('is-empty');
    el.textContent = `No se pudo leer la zona: ${e.message}`;
  }
  scheduleNames();
}

function buildJobs() {
  if (!S.files.length) return [];
  const f0 = S.files[0];
  if (S.mode === 'multi') {
    return S.files.map((f, i) => ({ fileIdx: i, pages: null, original: f.stem, pagina: i + 1 }));
  }
  const all = Array.from({ length: S.numPages }, (_, i) => i);
  if (S.mode === 'single') return [{ fileIdx: 0, pages: all, original: f0.stem, pagina: 1 }];
  return chunkPages(S.numPages, S.ppd).map((pages) => ({ fileIdx: 0, pages, original: f0.stem, pagina: pages[0] + 1 }));
}

function defaultName(job) {
  if (S.mode === 'single') return `${job.original}_firmado`;
  if (S.mode === 'multi') return job.original;
  return `${job.original}_p${String(job.pagina).padStart(4, '0')}`;
}

/** Nombre de un trabajo. Devuelve {name, fromText}. */
async function nameForJob(job) {
  if (!S.names.on || (!S.names.zone && !S.names.pattern.trim()) || S.mode === 'single') {
    return { name: defaultName(job), fromText: false };
  }
  let pages = job.pages;
  if (!pages) {
    const pdf = await pdfFor(job.fileIdx);
    pages = Array.from({ length: pdf.numPages }, (_, i) => i);
  }
  const rel = S.names.zone ? resolvePage(S.names.zone.page, pages.length) ?? 0 : 0;
  const { text } = await textOf(job.fileIdx, pages[rel], S.names.zone);
  const nombre = extractName(text);
  if (!nombre) return { name: defaultName(job), fromText: false };
  const name = applyTemplate(S.names.template.trim() || '{nombre}', { nombre, original: job.original, pagina: job.pagina });
  return { name: name || defaultName(job), fromText: true };
}

let namesTimer = null;
let namesRun = 0;
function scheduleNames() {
  clearTimeout(namesTimer);
  namesTimer = setTimeout(() => computeNamesList(false), 280);
}

async function computeNamesList(all) {
  const wrap = $('#names-list-wrap');
  const list = $('#names-list');
  const showNames = S.mode !== 'single' && S.files.length > 0;
  wrap.hidden = !showNames;
  if (!showNames) return;
  const run = ++namesRun;
  const jobs = buildJobs();
  const usingText = S.names.on && (S.names.zone || S.names.pattern.trim());
  // Con OCR o muchos archivos se calcula una muestra; "Comprobar todos" calcula el resto
  const limit = all ? jobs.length : (S.mode === 'multi' && usingText ? 6 : 60);
  $('#names-count').textContent = `${plural(jobs.length, 'documento', 'documentos')} resultantes`;
  const rows = jobs.map((job, i) => {
    const li = document.createElement('li');
    li.className = 'is-pending';
    const nm = document.createElement('span');
    nm.className = 'nm';
    nm.textContent = i < limit ? '…' : (usingText ? 'Sin comprobar' : `${defaultName(job)}.pdf`);
    const pg = document.createElement('span');
    pg.className = 'pg';
    if (job.pages) pg.textContent = job.pages.length > 1 ? `págs. ${job.pages[0] + 1}–${job.pages.at(-1) + 1}` : `pág. ${job.pages[0] + 1}`;
    li.append(nm, pg);
    return li;
  });
  list.replaceChildren(...rows);
  $('#names-refresh').hidden = !usingText || limit >= jobs.length;

  for (let i = 0; i < Math.min(limit, jobs.length); i++) {
    if (run !== namesRun) return;
    try {
      const { name, fromText } = await nameForJob(jobs[i]);
      if (run !== namesRun) return;
      rows[i].className = fromText || !usingText ? '' : 'is-fallback';
      rows[i].querySelector('.nm').textContent = `${name}.pdf`;
      rows[i].title = fromText || !usingText ? '' : 'No se encontró el texto: se usará el nombre por defecto';
    } catch {
      rows[i].className = 'is-fallback';
      rows[i].querySelector('.nm').textContent = `${defaultName(jobs[i])}.pdf`;
    }
  }
  if (run === namesRun && limit >= jobs.length) $('#names-refresh').hidden = true;
}

// ── Interfaz: modos, firma y validación ──────────────────────────────────

function refreshAll() {
  syncMode();
  const has = S.files.length > 0;
  const multi = S.mode === 'multi';
  $('#app').classList.toggle('is-empty', !has);

  // Cabecera del documento
  if (has) {
    if (multi) {
      const total = S.files.reduce((a, f) => a + f.size, 0);
      $('#file-name').textContent = plural(S.files.length, 'documento PDF', 'documentos PDF');
      $('#file-meta').textContent = `${fmtSize(total)} · se firmarán todos con las mismas opciones`;
    } else {
      $('#file-name').textContent = S.files[0].name;
      $('#file-meta').textContent = `${plural(S.numPages, 'página', 'páginas')} · ${fmtSize(S.files[0].size)}`;
    }
    $('#file-name').title = $('#file-name').textContent;
  }

  // Separar (solo con un PDF)
  $('#g-split').hidden = multi;
  $('#split-on').checked = S.split;
  $('#split-body').hidden = !S.split;
  if (S.split && has) {
    const n = Math.ceil(S.numPages / S.ppd);
    $('#ppd-unit').textContent = S.ppd === 1 ? 'página' : 'páginas';
    $('#ppd-note').textContent = `Saldrán ${plural(n, 'documento', 'documentos')} de ${plural(S.numPages, 'página', 'páginas')} en total.`;
  }

  // Nombres: cuando sale más de un documento
  $('#g-names').hidden = docCount() < 2;

  // Firma
  for (const p of $$('.sig-panel')) p.hidden = p.dataset.sig !== S.sigtype;
  $('#stamp-zone-note').hidden = S.pos !== 'zona';

  refreshNamesUI();
  refreshSummary();
  renderDesk();
}

function refreshNamesUI() {
  $('#names-body').hidden = !S.names.on;
  const hasZone = !!S.names.zone;
  $('#name-zone-btn span').textContent = hasZone ? 'Marcar de nuevo' : 'Marcar en la página';
  $('#name-zone-clear').hidden = !hasZone;
  if (!hasZone) $('#zone-read').hidden = true;
  scheduleNames();
}

function problems() {
  const out = [];
  if (!S.files.length) out.push('elegir un PDF');
  if (!signs() && S.mode !== 'separate') {
    out.push(S.mode === 'multi' ? 'elegir un tipo de firma' : 'elegir un tipo de firma o activar «Separar en varios documentos»');
  }
  if (signs()) {
    if (S.sigtype === 'digital') {
      if (!$('#firmante').value.trim()) out.push({ text: 'escribir el nombre del firmante', field: '#firmante' });
    } else if (S.sigtype === 'drawn' && !S.drawn) {
      out.push('dibujar tu firma');
    } else if (S.sigtype === 'image' && !S.image) {
      out.push('elegir la imagen de tu firma');
    }
  }
  return out;
}

function docCount() {
  if (!S.files.length) return 0;
  if (S.mode === 'multi') return S.files.length;
  if (S.mode === 'single') return 1;
  return Math.ceil(S.numPages / S.ppd);
}

function refreshSummary() {
  const btn = $('#run');
  const sum = $('#action-summary');
  const n = docCount();
  const how = { digital: 'con tu certificado mediante AutoFirma', drawn: 'con tu firma manuscrita', image: 'con la imagen de tu firma' }[S.sigtype];

  btn.textContent = S.mode === 'separate'
    ? (n ? `Separar en ${plural(n, 'documento', 'documentos')}` : 'Separar documento')
    : (n > 1 ? `Firmar ${plural(n, 'documento', 'documentos')}` : 'Firmar documento');

  const missing = problems();
  if (missing.length) {
    btn.disabled = true;
    const items = missing.map((m) => (typeof m === 'string' ? m : m.text));
    const last = items.pop();
    const text = items.length ? `${items.join(', ')} y ${last}` : last;
    sum.innerHTML = '';
    sum.append('Falta ', Object.assign(document.createElement('strong'), { textContent: text }), '.');
    return;
  }
  btn.disabled = S.busy;
  const f0 = S.files[0];
  let text;
  if (S.mode === 'single') text = `Se firmará «${f0.name}» ${how}.`;
  else if (S.mode === 'multi') text = `Se firmarán ${plural(n, 'PDF', 'PDF')} ${how}.`;
  else if (S.mode === 'split') text = `Se crearán ${plural(n, 'documento', 'documentos')} y se firmarán ${how}.`;
  else text = `Se crearán ${plural(n, 'documento', 'documentos')} sin firmar.`;
  sum.textContent = text;
}

// ── Proceso ───────────────────────────────────────────────────────────────

function progress(frac, text, { indeterminate = false } = {}) {
  $('#progress').hidden = false;
  const bar = $('#progress-bar');
  bar.classList.toggle('is-indeterminate', indeterminate);
  if (!indeterminate) bar.style.width = `${Math.round(Math.max(0, Math.min(1, frac)) * 100)}%`;
  $('#progress-text').textContent = text;
}
function progressDone() { $('#progress').hidden = true; }

function setBusy(b) {
  S.busy = b;
  $('#run').disabled = b || problems().length > 0;
  $('#app').toggleAttribute('aria-busy', b);
  for (const el of $$('.panel-scroll input, .panel-scroll button, .panel-scroll select')) el.disabled = b;
}

async function run() {
  if (S.busy || problems().length) return;
  setBusy(true);
  const out = [];
  try {
    const jobs = buildJobs();
    const total = jobs.length;
    const digital = signs() && S.sigtype === 'digital';
    const weight = digital ? 0.5 : 1;

    // 1) Nombres
    progress(0, 'Preparando los nombres de los archivos…');
    const names = [];
    for (let i = 0; i < total; i++) {
      names.push((await nameForJob(jobs[i])).name);
      if (S.names.on) progress((i / total) * 0.15 * weight, `Leyendo nombres: ${i + 1} de ${total}…`);
    }
    const finalNames = uniqueNames(names);

    // 2) Documentos
    const lines = digital ? stampLines({ firmante: $('#firmante').value.trim(), cargo: $('#cargo').value.trim(), centro: $('#centro').value.trim() }) : null;
    const img = S.sigtype === 'drawn' ? S.drawn : S.image;
    const skipped = [];
    const wholeFiles = S.mode === 'multi' || S.mode === 'single';
    // Al separar, el PDF de origen se carga una sola vez
    const splitSrc = wholeFiles ? null
      : await loadPdf(new Uint8Array(await S.files[0].file.arrayBuffer()), `«${S.files[0].name}»`);
    for (let i = 0; i < total; i++) {
      const job = jobs[i];
      progress((0.15 + (i / total) * 0.85) * weight, `${S.mode === 'separate' ? 'Separando' : 'Preparando'} ${i + 1} de ${total}…`);
      const f = S.files[job.fileIdx];
      let src = splitSrc;
      if (wholeFiles) {
        try {
          src = await loadPdf(new Uint8Array(await f.file.arrayBuffer()), `«${f.name}»`);
        } catch (e) {
          if (S.mode === 'multi' && e instanceof PdfError) { skipped.push(e.message); continue; }
          throw e;
        }
      }
      const n = job.pages ? job.pages.length : src.getPageCount();
      const pageIdx = job.pages || Array.from({ length: n }, (_, k) => k);
      const deco = {};
      if (digital) {
        deco.stamp = { lines, position: S.pos, zone: S.stampZone, page: S.pos === 'zona' ? resolvePage(S.stampZone.page, n) : null };
      } else if (signs() && img && S.sigZone) {
        const p = resolvePage(S.sigZone.page, n);
        if (p != null) deco.image = { bytes: img.bytes, zone: S.sigZone, page: p };
      }
      const bytes = await buildDocument(src, pageIdx, deco, { reuse: wholeFiles });
      out.push({ name: finalNames[i], bytes });
      await new Promise((r) => setTimeout(r, 0));
    }

    // 3) Firma digital
    if (digital && out.length) {
      progress(0.5, 'Abriendo AutoFirma… Si el navegador pregunta, permite que se abra.', { indeterminate: true });
      const signed = await signWithAutoFirma(out, (done, tot, phase) => {
        if (phase === 'connecting') {
          progress(0.5, `Elige tu certificado en AutoFirma para firmar ${plural(tot, 'documento', 'documentos')}.`, { indeterminate: true });
        } else {
          progress(0.5 + (done / tot) * 0.5, `Firmados ${done} de ${tot}…`);
        }
      });
      signed.forEach((b, i) => { out[i].bytes = b; });
    }

    progress(1, 'Hecho.');
    showResults(out, skipped);
  } catch (e) {
    if (e instanceof AutoFirmaError) {
      showError(e.kind === 'cancelled' ? 'Firma cancelada' : 'No se ha podido firmar', e.message, { autofirmaLink: e.kind === 'not-found' || e.kind === 'version' });
    } else if (e instanceof PdfError) {
      showError('No se puede usar este PDF', e.message);
    } else {
      console.error(e);
      showError('Algo ha fallado', `No se han podido preparar los documentos. ${e.message || ''}`);
    }
  } finally {
    setBusy(false);
    setTimeout(progressDone, 900);
    refreshSummary();
  }
}

// ── Resultados ────────────────────────────────────────────────────────────

function showResults(files, skipped) {
  S.results = files;
  const dlg = $('#result-dialog');
  const n = files.length;
  const verb = S.mode === 'separate' ? (n === 1 ? 'separado' : 'separados') : (n === 1 ? 'firmado' : 'firmados');
  $('#result-title').textContent = `${plural(n, 'documento', 'documentos')} ${verb}`;
  const sub = [];
  if (S.sigtype === 'digital' && signs()) sub.push('Con firma digital de AutoFirma.');
  if (skipped.length) sub.push(`Se han omitido ${plural(skipped.length, 'archivo', 'archivos')}: ${skipped.join(' ')}`);
  $('#result-sub').textContent = sub.join(' ');
  $('#result-list').replaceChildren(...files.map((f) => {
    const li = document.createElement('li');
    const nm = Object.assign(document.createElement('span'), { className: 'nm', textContent: `${f.name}.pdf` });
    const sz = Object.assign(document.createElement('span'), { className: 'sz', textContent: fmtSize(f.bytes.length) });
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-quiet btn-sm';
    b.setAttribute('aria-label', `Descargar ${f.name}.pdf`);
    b.innerHTML = '<svg class="ico"><use href="#i-download"/></svg>';
    b.addEventListener('click', () => downloadBlob(pdfBlob(f.bytes), `${f.name}.pdf`));
    li.append(nm, sz, b);
    return li;
  }));
  $('#result-download span').textContent = n === 1 ? 'Descargar PDF' : 'Descargar ZIP';
  $('#result-folder').hidden = !canPickFolder || n < 2;
  $('#result-status').textContent = '';
  dlg.showModal();
  $('#result-download').focus();
}

$('#result-download').addEventListener('click', async () => {
  const files = S.results;
  if (!files?.length) return;
  if (files.length === 1) {
    downloadBlob(pdfBlob(files[0].bytes), `${files[0].name}.pdf`);
    return;
  }
  const base = S.files.length === 1 ? S.files[0].stem : 'documentos';
  const suffix = S.mode === 'separate' ? 'separados' : 'firmados';
  $('#result-status').textContent = 'Preparando el ZIP…';
  await downloadZip(files, `${base}_${suffix}.zip`, (p) => { $('#result-status').textContent = `Preparando el ZIP… ${Math.round(p * 100)} %`; });
  $('#result-status').textContent = 'ZIP descargado.';
});

$('#result-folder').addEventListener('click', async () => {
  try {
    const { folder, written } = await saveToFolder(S.results, (p) => { $('#result-status').textContent = `Guardando… ${Math.round(p * 100)} %`; });
    $('#result-status').textContent = `${plural(written, 'archivo guardado', 'archivos guardados')} en la carpeta «${folder}».`;
  } catch (e) {
    if (e?.name === 'AbortError') return;
    $('#result-status').textContent = `No se pudo guardar en la carpeta: ${e.message}`;
  }
});
$('#result-close').addEventListener('click', () => $('#result-dialog').close());

function showError(title, body, { autofirmaLink = false } = {}) {
  $('#error-title').textContent = title;
  $('#error-body').textContent = body;
  $('#error-link').hidden = !autofirmaLink;
  $('#error-dialog').showModal();
}
$('#error-close').addEventListener('click', () => $('#error-dialog').close());

// ── Eventos ───────────────────────────────────────────────────────────────

// Separar en varios documentos
$('#split-on').addEventListener('change', async (e) => {
  S.split = e.target.checked;
  armNameZone(false);
  textCache.clear();
  syncMode();
  if (docCount() < 2) S.names.on = $('#names-on').checked = false;
  await ensureDefaultZones();
  refreshAll();
});

$('#pick-file').addEventListener('click', () => $('#file-input').click());
$('#change-file').addEventListener('click', () => $('#file-input').click());
$('#pick-folder').addEventListener('click', () => $('#folder-input').click());
for (const id of ['#file-input', '#folder-input']) {
  $(id).addEventListener('change', async (e) => {
    const files = [...e.target.files];
    e.target.value = '';
    if (files.length) {
      await setFiles(files);
      await ensureDefaultZones();
      refreshAll();
    }
  });
}

// Páginas por documento
const ppdInput = $('#ppd');
function setPpd(v) {
  const n = Math.max(1, Math.min(999, Number.parseInt(v, 10) || 1));
  S.ppd = n;
  ppdInput.value = n;
  textCache.clear();
  refreshAll();
}
ppdInput.addEventListener('change', () => setPpd(ppdInput.value));
for (const b of $$('.stepper-btn')) b.addEventListener('click', () => setPpd(S.ppd + Number(b.dataset.step)));

// Tipo de firma y sello
for (const r of $$('input[name="sigtype"]')) {
  r.addEventListener('change', async () => {
    S.sigtype = r.value;
    await ensureDefaultZones();
    refreshAll();
    saveData();
    if (S.sigtype !== 'digital') revealZone(S.sigZone);
    if (S.sigtype === 'drawn') setTimeout(() => pad._resize(), 0);
  });
}
for (const r of $$('input[name="pos"]')) {
  r.addEventListener('change', async () => {
    S.pos = r.value;
    await ensureDefaultZones();
    refreshAll();
    saveData();
    if (S.pos === 'zona') revealZone(S.stampZone);
  });
}
for (const id of ['#firmante', '#cargo', '#centro']) {
  $(id).addEventListener('input', () => {
    drawOverlay();
    refreshSummary();
    saveData();
  });
}

// Recordar datos (solo si se pide)
function saveData() {
  if (!$('#remember').checked) return;
  const data = {
    firmante: $('#firmante').value, cargo: $('#cargo').value, centro: $('#centro').value,
    pos: S.pos, sigtype: S.sigtype,
  };
  try { localStorage.setItem(STORE_KEY, JSON.stringify(data)); } catch { /* modo privado */ }
}
$('#remember').addEventListener('change', (e) => {
  if (e.target.checked) saveData();
  else try { localStorage.removeItem(STORE_KEY); } catch { /* nada */ }
});
function loadData() {
  let d = null;
  try { d = JSON.parse(localStorage.getItem(STORE_KEY) || 'null'); } catch { d = null; }
  if (!d) return;
  $('#remember').checked = true;
  $('#firmante').value = d.firmante || '';
  $('#cargo').value = d.cargo || '';
  $('#centro').value = d.centro || '';
  if (['inferior', 'izquierda', 'zona'].includes(d.pos)) {
    S.pos = d.pos;
    $(`input[name="pos"][value="${d.pos}"]`).checked = true;
  }
  if (['digital', 'drawn', 'image'].includes(d.sigtype)) {
    S.sigtype = d.sigtype;
    $(`input[name="sigtype"][value="${d.sigtype}"]`).checked = true;
  }
}

// Firma manuscrita
let padTimer = null;
const pad = new SignaturePad($('#pad'), {
  onChange: () => {
    $('#pad-hint').hidden = !pad.isEmpty;
    clearTimeout(padTimer);
    padTimer = setTimeout(async () => {
      const bytes = await pad.toPng();
      if (!bytes) {
        S.drawn = null;
      } else {
        const bitmap = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
        S.drawn = { bytes, width: bitmap.width, height: bitmap.height, bitmap };
      }
      await ensureDefaultZones();
      if (S.drawn) await revealZone(S.sigZone);
      drawOverlay();
      layoutZones();
      updateTip();
      refreshSummary();
    }, 120);
  },
});
$('#pad-undo').addEventListener('click', () => pad.undo());
$('#pad-clear').addEventListener('click', () => pad.clear());

// Firma en imagen
let imageFile = null;
async function loadImage() {
  if (!imageFile) return;
  try {
    const png = await imageToPng(imageFile, { removeWhite: $('#remove-white').checked });
    const bitmap = await createImageBitmap(new Blob([png.bytes], { type: 'image/png' }));
    S.image = { ...png, bitmap };
    const url = URL.createObjectURL(new Blob([png.bytes], { type: 'image/png' }));
    $('#img-preview-img').src = url;
    $('#img-preview').hidden = false;
    $('#img-empty').hidden = true;
    $('#pick-image').classList.add('has-image');
    $('#pick-image').setAttribute('aria-label', 'Cambiar la imagen de la firma');
    await ensureDefaultZones();
    await revealZone(S.sigZone);
  } catch {
    showError('No se puede usar esa imagen', 'Elige una imagen PNG, JPG, WebP, GIF o BMP.');
    S.image = null;
  }
  drawOverlay();
  layoutZones();
  updateTip();
  refreshSummary();
}
$('#pick-image').addEventListener('click', () => $('#image-input').click());
$('#image-input').addEventListener('change', (e) => {
  imageFile = e.target.files[0] || null;
  e.target.value = '';
  loadImage();
});
$('#remove-white').addEventListener('change', loadImage);

// Nombres
$('#names-on').addEventListener('change', (e) => {
  S.names.on = e.target.checked;
  if (!S.names.on) armNameZone(false);
  refreshNamesUI();
  layoutZones();
  refreshSummary();
});
$('#name-zone-btn').addEventListener('click', () => {
  if (!S.files.length) {
    showError('Primero elige un PDF', 'La zona se marca sobre la página del documento.');
    return;
  }
  armNameZone(!S.drawingNameZone);
});
$('#name-zone-clear').addEventListener('click', () => {
  S.names.zone = null;
  layoutZones();
  refreshNamesUI();
});
$('#pattern').addEventListener('input', (e) => { S.names.pattern = e.target.value; scheduleNames(); });
$('#template').addEventListener('input', (e) => { S.names.template = e.target.value; scheduleNames(); });
for (const t of $$('.token')) {
  t.addEventListener('click', () => {
    const inp = $('#template');
    const s = inp.selectionStart ?? inp.value.length;
    const en = inp.selectionEnd ?? s;
    inp.value = inp.value.slice(0, s) + t.dataset.token + inp.value.slice(en);
    inp.focus();
    inp.setSelectionRange(s + t.dataset.token.length, s + t.dataset.token.length);
    S.names.template = inp.value;
    scheduleNames();
  });
}
$('#names-refresh').addEventListener('click', () => computeNamesList(true));

// Paginación y archivo de referencia
async function go(delta) {
  const n = S.page + delta;
  if (n < 0 || n >= S.numPages) return;
  S.page = n;
  await renderDesk();
  if (S.names.zone) readNameZone();
}
$('#prev').addEventListener('click', () => go(-1));
$('#next').addEventListener('click', () => go(1));
$('#desk-file').addEventListener('change', async (e) => {
  S.page = 0;
  try {
    await showFile(Number(e.target.value));
  } catch (err) {
    showError('No se puede abrir este PDF', err.message);
  }
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && S.drawingNameZone) { armNameZone(false); return; }
  if (e.target.closest('input, textarea, select, .zone, dialog')) return;
  if (!S.files.length) return;
  if (e.key === 'PageDown' || (e.key === 'ArrowRight' && !e.altKey)) { e.preventDefault(); go(1); }
  if (e.key === 'PageUp' || (e.key === 'ArrowLeft' && !e.altKey)) { e.preventDefault(); go(-1); }
});

// Botón principal
$('#run').addEventListener('click', run);

// Privacidad
const privBtn = $('#privacy-btn');
const privPop = $('#privacy-pop');
privBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  const open = privPop.hidden;
  privPop.hidden = !open;
  privBtn.setAttribute('aria-expanded', String(open));
});
document.addEventListener('click', (e) => {
  if (!privPop.hidden && !privPop.contains(e.target)) {
    privPop.hidden = true;
    privBtn.setAttribute('aria-expanded', 'false');
  }
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !privPop.hidden) {
    privPop.hidden = true;
    privBtn.setAttribute('aria-expanded', 'false');
    privBtn.focus();
  }
});

// Arrastrar y soltar (archivos o carpetas) en toda la ventana
async function entriesToFiles(items) {
  const out = [];
  const walk = async (entry) => {
    if (!entry) return;
    if (entry.isFile) {
      out.push(await new Promise((res, rej) => entry.file(res, rej)));
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      let batch;
      do {
        batch = await new Promise((res, rej) => reader.readEntries(res, rej));
        for (const e of batch) await walk(e);
      } while (batch.length);
    }
  };
  for (const it of items) await walk(it.webkitGetAsEntry?.());
  return out;
}
let dragDepth = 0;
window.addEventListener('dragenter', (e) => {
  if (![...(e.dataTransfer?.types || [])].includes('Files')) return;
  e.preventDefault();
  dragDepth++;
  $('#drop-veil').hidden = false;
});
window.addEventListener('dragover', (e) => { if ([...(e.dataTransfer?.types || [])].includes('Files')) e.preventDefault(); });
window.addEventListener('dragleave', () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) $('#drop-veil').hidden = true;
});
window.addEventListener('drop', async (e) => {
  e.preventDefault();
  dragDepth = 0;
  $('#drop-veil').hidden = true;
  if (S.busy) return;
  const items = [...(e.dataTransfer?.items || [])].filter((i) => i.kind === 'file');
  let files = [];
  if (items.length && items[0].webkitGetAsEntry) files = await entriesToFiles(items);
  else files = [...(e.dataTransfer?.files || [])];
  if (!files.length) return;
  await setFiles(files);
  await ensureDefaultZones();
  refreshAll();
});

// Redimensionado de la mesa
let resizeTimer = null;
new ResizeObserver(() => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => { if (S.files.length) renderDesk(); }, 120);
}).observe($('#stage'));

// Aviso en móvil para la firma digital
if (isMobile()) {
  const note = $('.sig-panel[data-sig="digital"] .note');
  note.textContent = 'La firma con certificado necesita AutoFirma en un ordenador. Desde el móvil puedes usar la firma manuscrita o con imagen.';
}

// ── Inicio ────────────────────────────────────────────────────────────────

(async () => {
  loadData();
  metrics = await getMetrics();
  refreshAll();
})();
