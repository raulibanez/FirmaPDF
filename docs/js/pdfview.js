// pdf.js: renderizado de páginas, texto dentro de una zona y OCR local.

import * as pdfjs from '../vendor/pdfjs/pdf.min.js';

const BASE = new URL('../vendor/', import.meta.url).href;

// Los workers creados desde una URL normal no heredan la política de seguridad
// (CSP) de la página. Creados desde un blob: sí la heredan, así que el navegador
// también les impide conectarse a cualquier sitio externo.
function blobModuleWorker(url) {
  const src = new Blob([`import ${JSON.stringify(url)};`], { type: 'text/javascript' });
  return new Worker(URL.createObjectURL(src), { type: 'module' });
}
pdfjs.GlobalWorkerOptions.workerPort = blobModuleWorker(`${BASE}pdfjs/pdf.worker.min.js`);

export async function openPdf(bytes) {
  // pdf.js se queda con el buffer: se le pasa una copia
  const task = pdfjs.getDocument({
    data: bytes.slice(),
    cMapUrl: `${BASE}pdfjs/cmaps/`,
    cMapPacked: true,
    standardFontDataUrl: `${BASE}pdfjs/standard_fonts/`,
    wasmUrl: `${BASE}pdfjs/wasm/`,
    iccUrl: `${BASE}pdfjs/iccs/`,
    isEvalSupported: false,
    enableScripting: false,
  });
  return task.promise;
}

/** Tamaño visual de la página en puntos (con rotación aplicada). */
export function pageSize(page) {
  const vp = page.getViewport({ scale: 1 });
  return { W: vp.width, H: vp.height };
}

/** Pinta la página en un canvas a `cssWidth` px de ancho, con nitidez retina. */
export async function renderPage(page, canvas, cssWidth) {
  const base = page.getViewport({ scale: 1 });
  const dpr = Math.min(window.devicePixelRatio || 1, 3);
  const scale = (cssWidth / base.width) * dpr;
  const vp = page.getViewport({ scale });
  canvas.width = Math.round(vp.width);
  canvas.height = Math.round(vp.height);
  canvas.style.width = `${cssWidth}px`;
  canvas.style.height = `${(cssWidth * base.height) / base.width}px`;
  const ctx = canvas.getContext('2d', { alpha: false });
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  const task = page.render({ canvasContext: ctx, canvas, viewport: vp });
  await task.promise;
  return task;
}

// ── Texto dentro de una zona ──────────────────────────────────────────────

const measureCtx = (() => {
  const c = document.createElement('canvas').getContext('2d');
  c.font = '100px Helvetica, Arial, sans-serif';
  return c;
})();

/**
 * Texto incrustado cuyo centro de carácter cae dentro de la zona.
 * zone: {x0,y0,x1,y1} en puntos, origen arriba-izquierda (coordenadas visuales).
 * Sin zona: todo el texto de la página.
 */
export async function textInZone(page, zone) {
  const vp = page.getViewport({ scale: 1 });
  const content = await page.getTextContent();
  const glyphs = [];
  for (const item of content.items) {
    if (!item.str) {
      if (item.hasEOL) glyphs.push({ eol: true });
      continue;
    }
    const tx = pdfjs.Util.transform(vp.transform, item.transform);
    const fontH = Math.hypot(tx[2], tx[3]) || 1;
    const angle = Math.atan2(tx[1], tx[0]);
    const cos = Math.cos(angle);
    const sin = Math.sin(angle);
    const widthVp = item.width * (Math.hypot(tx[0], tx[1]) / Math.hypot(item.transform[0], item.transform[1]) || 1);
    // Reparto del ancho entre caracteres con métricas aproximadas
    const total = measureCtx.measureText(item.str).width || 1;
    let acc = 0;
    const chars = [...item.str];
    for (const ch of chars) {
      const w = measureCtx.measureText(ch).width;
      const mid = ((acc + w / 2) / total) * widthVp;
      acc += w;
      // Centro del carácter: avance sobre la línea base y media altura hacia arriba
      const cx = tx[4] + mid * cos + (fontH * 0.35) * sin;
      const cy = tx[5] + mid * sin - (fontH * 0.35) * cos;
      glyphs.push({ ch, cx, cy, h: fontH, base: tx[5] });
    }
    glyphs.push({ sep: true, eol: !!item.hasEOL });
  }

  const inside = (g) => !zone || (g.cx >= zone.x0 && g.cx <= zone.x1 && g.cy >= zone.y0 && g.cy <= zone.y1);

  // Reconstrucción en orden de lectura por líneas
  const sel = [];
  let lastWasSep = true;
  for (const g of glyphs) {
    if (g.ch !== undefined) {
      if (inside(g)) { sel.push(g); lastWasSep = false; }
    } else if (!lastWasSep) {
      sel.push(g);
      lastWasSep = true;
    }
  }
  const lines = [];
  let cur = null;
  let prev = null;
  for (const g of sel) {
    if (g.ch === undefined) {
      if (g.eol) { cur = null; prev = null; } else if (cur) cur.text += ' ';
      continue;
    }
    if (!cur || (prev && Math.abs(g.base - prev.base) > g.h * 0.6)) {
      cur = { y: g.base, x: g.cx, text: '' };
      lines.push(cur);
    }
    cur.text += g.ch;
    prev = g;
  }
  lines.sort((a, b) => (Math.abs(a.y - b.y) > 2 ? a.y - b.y : a.x - b.x));
  return lines.map((l) => l.text.replace(/\s+/g, ' ').trim()).filter(Boolean).join('\n');
}

// ── OCR (Tesseract.js, todo local) ────────────────────────────────────────

let ocrWorkerPromise = null;

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src;
    s.onload = resolve;
    s.onerror = () => reject(new Error(`No se pudo cargar ${src}`));
    document.head.appendChild(s);
  });
}

function simdSupported() {
  try {
    return WebAssembly.validate(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3,
      2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11]));
  } catch { return false; }
}

async function getOcrWorker(onProgress) {
  if (!ocrWorkerPromise) {
    ocrWorkerPromise = (async () => {
      if (!window.Tesseract) await loadScript(`${BASE}tesseract/tesseract.min.js`);
      const core = simdSupported() ? 'tesseract-core-simd-lstm.wasm.js' : 'tesseract-core-lstm.wasm.js';
      return window.Tesseract.createWorker('spa', 1, {
        workerPath: `${BASE}tesseract/worker.min.js`,
        corePath: `${BASE}tesseract/${core}`,
        langPath: `${BASE}tesseract/lang`,
        workerBlobURL: true, // worker desde blob: hereda la CSP de la página
        cacheMethod: 'none',
        logger: (m) => onProgress?.(m),
      });
    })().catch((e) => { ocrWorkerPromise = null; throw e; });
  }
  return ocrWorkerPromise;
}

/** Reconoce el texto de una zona renderizándola a 300 ppp. */
export async function ocrZone(page, zone, onProgress) {
  const scale = 300 / 72;
  const vp = page.getViewport({ scale });
  const w = Math.max(1, Math.round((zone.x1 - zone.x0) * scale));
  const h = Math.max(1, Math.round((zone.y1 - zone.y0) * scale));
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d', { alpha: false });
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, w, h);
  await page.render({
    canvasContext: ctx, canvas, viewport: vp,
    transform: [1, 0, 0, 1, -zone.x0 * scale, -zone.y0 * scale],
  }).promise;
  const worker = await getOcrWorker(onProgress);
  const { data } = await worker.recognize(canvas);
  return (data.text || '').trim();
}

/** Texto de la zona: primero el incrustado y, si no hay, OCR. */
export async function readZone(page, zone, { allowOcr = true, onOcr } = {}) {
  const text = await textInZone(page, zone);
  if (text || !zone || !allowOcr) return { text, ocr: false };
  onOcr?.({ status: 'start' });
  const t = await ocrZone(page, zone, onOcr);
  return { text: t, ocr: true };
}
