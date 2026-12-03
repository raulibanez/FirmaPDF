// Operaciones sobre PDF con pdf-lib (cargado como script global PDFLib).
// Separar, sellar y superponer firma en imagen. Todo en memoria, en el navegador.

import { drawStamp, fitImage } from './stamp.js';

const { PDFDocument, StandardFonts, rgb, degrees, pushGraphicsState, popGraphicsState,
  concatTransformationMatrix } = window.PDFLib;

// ── Métricas de Helvetica (compartidas con la vista previa) ───────────────

let metricsPromise = null;

/** Devuelve {width(text,bold,size), clean(text)} con las métricas exactas de pdf-lib. */
export function getMetrics() {
  if (!metricsPromise) {
    metricsPromise = (async () => {
      const doc = await PDFDocument.create();
      const regular = await doc.embedFont(StandardFonts.Helvetica);
      const bold = await doc.embedFont(StandardFonts.HelveticaBold);
      const okCache = new Map();
      const encodable = (ch) => {
        if (!okCache.has(ch)) {
          try { regular.encodeText(ch); okCache.set(ch, true); } catch { okCache.set(ch, false); }
        }
        return okCache.get(ch);
      };
      const clean = (text) => {
        // Helvetica estándar usa WinAnsi: se descompone lo que no encaje (p.ej. "ł" -> "l")
        let out = '';
        for (const ch of text) {
          if (encodable(ch)) { out += ch; continue; }
          const base = ch.normalize('NFD').replace(/[̀-ͯ]/g, '');
          out += [...base].every(encodable) ? base : '?';
        }
        return out;
      };
      return {
        clean,
        width: (text, isBold, size) => (isBold ? bold : regular).widthOfTextAtSize(clean(text), size),
      };
    })();
  }
  return metricsPromise;
}

// ── Painter sobre pdf-lib ─────────────────────────────────────────────────

function roundRectPath(w, h, r) {
  // Trazado SVG (y hacia abajo) con esquinas en curvas de Bézier.
  const k = 0.5523 * r;
  return [
    `M ${r} 0`, `L ${w - r} 0`, `C ${w - r + k} 0 ${w} ${r - k} ${w} ${r}`,
    `L ${w} ${h - r}`, `C ${w} ${h - r + k} ${w - r + k} ${h} ${w - r} ${h}`,
    `L ${r} ${h}`, `C ${r - k} ${h} 0 ${h - r + k} 0 ${h - r}`,
    `L 0 ${r}`, `C 0 ${r - k} ${r - k} 0 ${r} 0`, 'Z',
  ].join(' ');
}

class PdfLibPainter {
  constructor(page, fonts, metrics) {
    this.page = page;
    this.fonts = fonts;
    this.metrics = metrics;
  }
  width(text, bold, size) { return this.metrics.width(text, bold, size); }
  rect(x, y, w, h, r, o) {
    this.page.drawSvgPath(roundRectPath(w, h, r), {
      x, y: y + h,
      color: o.fill ? rgb(...o.fill) : undefined,
      opacity: o.fill ? (o.fillOpacity ?? 1) : undefined,
      borderColor: o.stroke ? rgb(...o.stroke) : undefined,
      borderWidth: o.stroke ? o.lineWidth : undefined,
    });
  }
  line(x1, y1, x2, y2, o) {
    this.page.drawLine({ start: { x: x1, y: y1 }, end: { x: x2, y: y2 }, thickness: o.width, color: rgb(...o.color) });
  }
  text(str, x, y, o) {
    this.page.drawText(this.metrics.clean(str), {
      x, y, size: o.size, font: o.bold ? this.fonts.bold : this.fonts.regular,
      color: rgb(...o.color), rotate: o.rotate ? degrees(o.rotate) : undefined,
    });
  }
}

// ── Geometría de página ───────────────────────────────────────────────────

/** Tamaño visual (tal y como se ve, con /Rotate aplicado) y matriz visual->usuario. */
export function pageGeometry(page) {
  let box;
  try { box = page.getCropBox(); } catch { box = null; }
  if (!box || box.width < 10 || box.height < 10) box = page.getMediaBox();
  if (!box || box.width < 10 || box.height < 10) box = { x: 0, y: 0, width: 595.28, height: 841.89 };
  const { x: cx, y: cy, width: w, height: h } = box;
  const rot = (((page.getRotation().angle || 0) % 360) + 360) % 360;
  // Matrices [a b c d e f] que convierten coordenadas visuales (origen abajo-izquierda)
  // en coordenadas de usuario de la página.
  switch (rot) {
    case 90: return { W: h, H: w, m: [0, 1, -1, 0, cx + w, cy] };
    case 180: return { W: w, H: h, m: [-1, 0, 0, -1, cx + w, cy + h] };
    case 270: return { W: h, H: w, m: [0, -1, 1, 0, cx, cy + h] };
    default: return { W: w, H: h, m: [1, 0, 0, 1, cx, cy] };
  }
}

async function withVisualSpace(page, fn) {
  const g = pageGeometry(page);
  page.node.normalize();
  page.pushOperators(pushGraphicsState(), concatTransformationMatrix(...g.m));
  try {
    await fn(g);
  } finally {
    page.pushOperators(popGraphicsState());
  }
}

// ── Carga ─────────────────────────────────────────────────────────────────

export class PdfError extends Error {}

export async function loadPdf(bytes, name = 'El PDF') {
  try {
    const doc = await PDFDocument.load(bytes, { updateMetadata: false });
    if (doc.getPageCount() === 0) throw new PdfError(`${name} no contiene páginas.`);
    return doc;
  } catch (e) {
    if (e instanceof PdfError) throw e;
    if (/encrypt/i.test(e.message)) {
      throw new PdfError(`${name} está protegido con contraseña. Quita la protección y vuelve a intentarlo.`);
    }
    throw new PdfError(`${name} no se puede leer. Puede que esté dañado o que no sea un PDF.`);
  }
}

// ── Composición de documentos de salida ──────────────────────────────────

/**
 * Prepara un documento de salida.
 * @param src         PDFDocument de origen
 * @param pageIdx     índices de página a incluir (en orden)
 * @param decorate    {stamp?:{lines,position,zone,page}, image?:{bytes,zone,page}}
 *                    `page` es el índice relativo dentro del documento de salida.
 * @param reuse       si true y se incluyen todas las páginas, se modifica `src` directamente
 */
export async function buildDocument(src, pageIdx, decorate, { reuse = false } = {}) {
  let out;
  if (reuse) {
    out = src;
  } else {
    out = await PDFDocument.create();
    const copied = await out.copyPages(src, pageIdx);
    copied.forEach((p) => out.addPage(p));
  }
  const pages = out.getPages();
  const { stamp, image } = decorate || {};

  if (stamp) {
    const metrics = await getMetrics();
    const fonts = {
      regular: await out.embedFont(StandardFonts.Helvetica),
      bold: await out.embedFont(StandardFonts.HelveticaBold),
    };
    for (let i = 0; i < pages.length; i++) {
      if (stamp.position === 'zona' && i !== stamp.page) continue;
      await withVisualSpace(pages[i], (g) => {
        drawStamp(new PdfLibPainter(pages[i], fonts, metrics), g.W, g.H, stamp.lines, stamp.position, stamp.zone);
      });
    }
  }

  if (image && image.zone && image.page < pages.length) {
    const png = await out.embedPng(image.bytes);
    const page = pages[image.page];
    await withVisualSpace(page, (g) => {
      const r = fitImage(image.zone, g.H, png.width, png.height);
      if (r) page.drawImage(png, { x: r.x, y: r.y, width: r.w, height: r.h });
    });
  }

  return out.save({ useObjectStreams: false });
}

/** Trocea un número de páginas en grupos de `ppd`. */
export function chunkPages(total, ppd) {
  const chunks = [];
  const n = Math.max(1, ppd | 0);
  for (let s = 0; s < total; s += n) {
    chunks.push(Array.from({ length: Math.min(n, total - s) }, (_, k) => s + k));
  }
  return chunks;
}
