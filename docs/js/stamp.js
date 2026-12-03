// Geometría del sello visible y de la firma en imagen.
//
// Todo se dibuja a través de un "painter" abstracto en coordenadas visuales
// de la página (puntos PDF, origen abajo-izquierda tal y como se ve la página).
// Hay dos implementaciones: una sobre pdf-lib (el PDF final) y otra sobre
// <canvas> (la vista previa). Así la vista previa es exactamente lo que se firma.
//
// Port fiel de _sello_inferior / _sello_izquierda / _sello_zona de FirmaPDF.py.

export const MM = 72 / 25.4;

export const STAMP_COLORS = {
  accent: [0x1a / 255, 0x52 / 255, 0x76 / 255], // #1a5276, como la versión de escritorio
  fill: [0.96, 0.96, 0.96],
  fillOpacity: 0.9,
  border: [0.75, 0.75, 0.75],
  text: [0.2, 0.2, 0.2],
};

export function stampLines({ firmante, cargo, centro }, date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  const lines = ['DOCUMENTO FIRMADO DIGITALMENTE'];
  let lf = `Firmante: ${firmante}`;
  if (cargo) lf += ` – ${cargo}`;
  lines.push(lf);
  if (centro) lines.push(centro);
  const d = `${pad(date.getDate())}/${pad(date.getMonth() + 1)}/${date.getFullYear()}`;
  const t = `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  lines.push(`Fecha: ${d}  ${t}`);
  return lines;
}

function fitFontSize(painter, text, maxWidth, startSize, minSize = 4) {
  let sz = startSize;
  while (sz > minSize) {
    if (painter.width(text, true, sz) <= maxWidth) return sz;
    sz -= 0.5;
  }
  return minSize;
}

/**
 * Dibuja el sello.
 * @param painter  implementación de dibujo
 * @param W,H      tamaño visual de la página en puntos
 * @param lines    líneas del sello
 * @param position 'inferior' | 'izquierda' | 'zona'
 * @param zone     {x0,y0,x1,y1} en puntos, origen arriba-izquierda (solo 'zona')
 */
export function drawStamp(painter, W, H, lines, position, zone) {
  if (position === 'inferior') return stampBottom(painter, W, H, lines);
  if (position === 'izquierda') return stampLeft(painter, W, H, lines);
  if (position === 'zona' && zone) return stampZone(painter, W, H, lines, zone);
}

function stampBottom(p, W, H, lines) {
  const C = STAMP_COLORS;
  const mh = Math.min(15 * MM, W * 0.05);
  const mv = Math.min(10 * MM, H * 0.025);
  const lead = 4.5 * MM;
  const pad = 4 * MM;
  const boxH = lines.length * lead + 2 * pad + MM;
  const boxW = Math.max(W - 2 * mh, 20 * MM);
  const r = Math.min(1.5 * MM, boxW / 4, boxH / 4);

  p.rect(mh, mv, boxW, boxH, r, { fill: C.fill, fillOpacity: C.fillOpacity, stroke: C.border, lineWidth: 0.4 });
  p.line(mh + r, mv + boxH, mh + boxW - r, mv + boxH, { color: C.accent, width: 1.2 });

  const tx = mh + pad + MM;
  const ty = mv + boxH - pad - 3 * MM;
  lines.forEach((ln, i) => {
    p.text(ln, tx, ty - i * lead, {
      bold: i === 0, size: i === 0 ? 9 : 8, color: i === 0 ? C.accent : C.text,
    });
  });
}

function stampLeft(p, W, H, lines) {
  const C = STAMP_COLORS;
  const m = Math.min(6 * MM, W * 0.02);
  const lead = 4 * MM;
  const pad = 3 * MM;
  const boxW = lines.length * lead + 2 * pad + MM;
  let boxH = Math.min(H * 0.5, H - 60 * MM);
  boxH = Math.max(boxH, 40 * MM);
  const boxY = (H - boxH) / 2;
  const r = Math.min(1.5 * MM, boxW / 4, boxH / 4);

  p.rect(m, boxY, boxW, boxH, r, { fill: C.fill, fillOpacity: C.fillOpacity, stroke: C.border, lineWidth: 0.4 });
  p.line(m + boxW, boxY + r, m + boxW, boxY + boxH - r, { color: C.accent, width: 1.2 });

  // Texto girado 90º, centrado en la franja. Equivale a translate+rotate(90)
  // y drawCentredString(0, -i*lead) de reportlab.
  const ox = m + pad + 2 * MM;
  const oy = boxY + boxH / 2;
  lines.forEach((ln, i) => {
    const bold = i === 0;
    const size = bold ? 8 : 7;
    const w = p.width(ln, bold, size);
    // Punto local (-w/2, -i*lead) rotado 90º: (x,y) -> (-y, x)
    const lx = -w / 2;
    const ly = -i * lead;
    p.text(ln, ox - ly, oy + lx, { bold, size, color: bold ? C.accent : C.text, rotate: 90 });
  });
}

function stampZone(p, W, H, linesIn, zone) {
  const C = STAMP_COLORS;
  const rx = zone.x0;
  const ry = H - zone.y1;
  const rw = zone.x1 - zone.x0;
  const rh = zone.y1 - zone.y0;
  if (rw < 10 || rh < 10) return;

  const pad = Math.min(4 * MM, rw * 0.06, rh * 0.08);
  const r = Math.min(2.5 * MM, rw / 6, rh / 6);
  const availW = rw - 2 * pad;

  p.rect(rx, ry, rw, rh, r, { fill: C.fill, fillOpacity: C.fillOpacity, stroke: C.accent, lineWidth: 1.2 });

  const lines = linesIn.map((l) => l.toLocaleUpperCase('es'));
  const n = lines.length;
  const availH = rh - 2 * pad;
  const lead = Math.min(6 * MM, availH / Math.max(n + 0.3, 1));
  let headerSz = Math.min(12, Math.max(5, (lead / MM) * 1.5));
  let bodySz = Math.min(10, Math.max(4, headerSz * 0.78));

  headerSz = fitFontSize(p, lines[0], availW, headerSz);
  bodySz = Math.min(bodySz, headerSz * 0.85);
  for (const ln of lines.slice(1)) bodySz = fitFontSize(p, ln, availW, bodySz);

  const tx = rx + pad;
  // Bloque de texto centrado verticalmente cuando la zona es más alta de lo necesario
  const used = headerSz * 0.75 + lead * (n - 1) + lead * 0.35;
  const slack = Math.max(0, availH - used);
  let ty = ry + rh - pad - headerSz * 0.4 - slack / 2;
  p.text(lines[0], tx, ty, { bold: true, size: headerSz, color: C.accent });

  const sepY = ty - lead * 0.35;
  p.line(tx, sepY, rx + rw - pad, sepY, { color: C.accent, width: 0.8 });

  ty = sepY - lead * 0.65;
  for (const ln of lines.slice(1)) {
    p.text(ln, tx, ty, { bold: true, size: bodySz, color: C.text });
    ty -= lead;
  }
}

/** Rectángulo donde cabe la imagen manteniendo proporción, centrada (anchor='c'). */
export function fitImage(zone, H, imgW, imgH) {
  const rw = zone.x1 - zone.x0;
  const rh = zone.y1 - zone.y0;
  if (rw < 5 || rh < 5) return null;
  const s = Math.min(rw / imgW, rh / imgH);
  const w = imgW * s;
  const h = imgH * s;
  return { x: zone.x0 + (rw - w) / 2, y: H - zone.y1 + (rh - h) / 2, w, h };
}

// ── Painter sobre <canvas> (vista previa) ─────────────────────────────────

const rgb = (c, a = 1) => `rgba(${Math.round(c[0] * 255)},${Math.round(c[1] * 255)},${Math.round(c[2] * 255)},${a})`;

export class CanvasPainter {
  /** ctx con transformación ya aplicada: 1 unidad = 1 pt, origen abajo-izquierda. */
  constructor(ctx, metrics) {
    this.ctx = ctx;
    this.metrics = metrics;
  }
  width(text, bold, size) {
    return this.metrics.width(text, bold, size);
  }
  rect(x, y, w, h, r, o) {
    const c = this.ctx;
    c.beginPath();
    c.roundRect(x, y, w, h, r);
    if (o.fill) { c.fillStyle = rgb(o.fill, o.fillOpacity ?? 1); c.fill(); }
    if (o.stroke) { c.strokeStyle = rgb(o.stroke); c.lineWidth = o.lineWidth; c.stroke(); }
  }
  line(x1, y1, x2, y2, o) {
    const c = this.ctx;
    c.beginPath();
    c.moveTo(x1, y1);
    c.lineTo(x2, y2);
    c.strokeStyle = rgb(o.color);
    c.lineWidth = o.width;
    c.lineCap = 'butt';
    c.stroke();
  }
  text(str, x, y, o) {
    const c = this.ctx;
    c.save();
    c.translate(x, y);
    if (o.rotate) c.rotate((o.rotate * Math.PI) / 180);
    c.scale(1, -1);
    c.font = `${o.bold ? 700 : 400} ${o.size}px Helvetica, Arial, "Liberation Sans", sans-serif`;
    c.fillStyle = rgb(o.color);
    c.textBaseline = 'alphabetic';
    // Ajuste horizontal para que el ancho coincida con las métricas de Helvetica
    const real = c.measureText(str).width;
    const target = this.width(str, o.bold, o.size);
    if (real > 0 && Math.abs(real - target) > 0.01) c.scale(target / real, 1);
    c.fillText(str, 0, 0);
    c.restore();
  }
  image(img, x, y, w, h) {
    const c = this.ctx;
    c.save();
    c.translate(x, y + h);
    c.scale(1, -1);
    c.drawImage(img, 0, 0, w, h);
    c.restore();
  }
}
