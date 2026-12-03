// Firma manuscrita con ratón, dedo o lápiz.
// Trazo suavizado (Catmull-Rom) con grosor variable según presión o velocidad.

const INK = [29, 63, 149]; // azul bolígrafo

export class SignaturePad {
  constructor(canvas, { onChange } = {}) {
    this.canvas = canvas;
    this.onChange = onChange;
    this.strokes = [];
    this.current = null;
    this.ctx = canvas.getContext('2d');
    this._resize = this._resize.bind(this);
    new ResizeObserver(this._resize).observe(canvas);
    canvas.addEventListener('pointerdown', (e) => this._down(e));
    canvas.addEventListener('pointermove', (e) => this._move(e));
    canvas.addEventListener('pointerup', (e) => this._up(e));
    canvas.addEventListener('pointercancel', (e) => this._up(e));
    this._resize();
  }

  get isEmpty() { return this.strokes.length === 0; }

  clear() {
    this.strokes = [];
    this._redraw();
    this.onChange?.();
  }

  undo() {
    this.strokes.pop();
    this._redraw();
    this.onChange?.();
  }

  _resize() {
    const r = this.canvas.getBoundingClientRect();
    if (!r.width) return;
    const dpr = window.devicePixelRatio || 1;
    this.canvas.width = Math.round(r.width * dpr);
    this.canvas.height = Math.round(r.height * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.cssW = r.width;
    this.cssH = r.height;
    this._redraw();
  }

  _pt(e) {
    const r = this.canvas.getBoundingClientRect();
    // Coordenadas normalizadas: la firma sobrevive a cambios de tamaño
    return {
      x: (e.clientX - r.left) / r.width,
      y: (e.clientY - r.top) / r.width,
      p: e.pointerType === 'pen' && e.pressure > 0 ? e.pressure : null,
      t: e.timeStamp,
    };
  }

  _down(e) {
    if (e.button !== 0 && e.pointerType === 'mouse') return;
    e.preventDefault();
    this.canvas.setPointerCapture(e.pointerId);
    this.current = [this._pt(e)];
    this.strokes.push(this.current);
    this._redraw();
  }

  _move(e) {
    if (!this.current) return;
    e.preventDefault();
    const events = e.getCoalescedEvents ? e.getCoalescedEvents() : [e];
    for (const ev of events) {
      const p = this._pt(ev);
      const last = this.current[this.current.length - 1];
      if (Math.hypot(p.x - last.x, p.y - last.y) * this.cssW < 1.2) continue;
      this.current.push(p);
    }
    this._redraw();
  }

  _up() {
    if (!this.current) return;
    this.current = null;
    this.onChange?.();
  }

  _redraw() {
    const c = this.ctx;
    c.clearRect(0, 0, this.cssW || 0, this.cssH || 0);
    for (const s of this.strokes) drawStroke(c, s, this.cssW, 2.6);
  }

  /** PNG transparente, recortado a la firma, a alta resolución. */
  async toPng(targetWidth = 1400) {
    if (this.isEmpty) return null;
    const scale = targetWidth;
    const width = 1 * scale;
    const height = (this.cssH / this.cssW) * scale;
    const cv = document.createElement('canvas');
    cv.width = Math.ceil(width);
    cv.height = Math.ceil(height);
    const c = cv.getContext('2d');
    for (const s of this.strokes) drawStroke(c, s, scale, (2.6 * scale) / this.cssW);
    const box = alphaBounds(c, cv.width, cv.height);
    if (!box) return null;
    const pad = Math.round(scale * 0.01);
    const x = Math.max(0, box.x - pad);
    const y = Math.max(0, box.y - pad);
    const w = Math.min(cv.width - x, box.w + 2 * pad);
    const h = Math.min(cv.height - y, box.h + 2 * pad);
    const out = document.createElement('canvas');
    out.width = w;
    out.height = h;
    out.getContext('2d').drawImage(cv, x, y, w, h, 0, 0, w, h);
    const blob = await new Promise((res) => out.toBlob(res, 'image/png'));
    return new Uint8Array(await blob.arrayBuffer());
  }
}

function catmull(points, steps) {
  if (points.length < 3) return points;
  const pts = [points[0], ...points, points[points.length - 1]];
  const out = [];
  for (let i = 1; i < pts.length - 2; i++) {
    const [p0, p1, p2, p3] = [pts[i - 1], pts[i], pts[i + 1], pts[i + 2]];
    for (let s = 0; s < steps; s++) {
      const t = s / steps;
      const t2 = t * t;
      const t3 = t2 * t;
      const f = (k) => 0.5 * ((2 * p1[k]) + (-p0[k] + p2[k]) * t
        + (2 * p0[k] - 5 * p1[k] + 4 * p2[k] - p3[k]) * t2
        + (-p0[k] + 3 * p1[k] - 3 * p2[k] + p3[k]) * t3);
      out.push({ x: f('x'), y: f('y'), w: p1.w + (p2.w - p1.w) * t });
    }
  }
  out.push(points[points.length - 1]);
  return out;
}

function drawStroke(ctx, stroke, scale, baseWidth) {
  if (!stroke.length) return;
  // Grosor: presión del lápiz si existe; si no, más fino cuanto más rápido
  const pts = stroke.map((p, i) => {
    let w;
    if (p.p != null) {
      w = 0.45 + p.p * 0.9;
    } else if (i === 0) {
      w = 1;
    } else {
      const prev = stroke[i - 1];
      const d = Math.hypot(p.x - prev.x, p.y - prev.y) * 1000;
      const dt = Math.max(1, p.t - prev.t);
      w = Math.max(0.55, Math.min(1.15, 1.25 - (d / dt) * 0.35));
    }
    return { x: p.x, y: p.y, w };
  });
  // Suavizado del grosor
  for (let i = 1; i < pts.length; i++) pts[i].w = pts[i - 1].w * 0.6 + pts[i].w * 0.4;

  ctx.fillStyle = `rgb(${INK.join(',')})`;
  ctx.strokeStyle = ctx.fillStyle;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';

  if (pts.length === 1) {
    ctx.beginPath();
    ctx.arc(pts[0].x * scale, pts[0].y * scale, baseWidth * 0.55, 0, Math.PI * 2);
    ctx.fill();
    return;
  }
  const smooth = catmull(pts, 8);
  for (let i = 1; i < smooth.length; i++) {
    const a = smooth[i - 1];
    const b = smooth[i];
    ctx.beginPath();
    ctx.lineWidth = baseWidth * (a.w + b.w) / 2;
    ctx.moveTo(a.x * scale, a.y * scale);
    ctx.lineTo(b.x * scale, b.y * scale);
    ctx.stroke();
  }
}

function alphaBounds(ctx, w, h) {
  const { data } = ctx.getImageData(0, 0, w, h);
  let minX = w; let minY = h; let maxX = -1; let maxY = -1;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      if (data[(y * w + x) * 4 + 3] > 8) {
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
  }
  return maxX < 0 ? null : { x: minX, y: minY, w: maxX - minX + 1, h: maxY - minY + 1 };
}

/**
 * Normaliza una imagen de firma a PNG. Opcionalmente vuelve transparente el
 * fondo claro (firmas escaneadas o fotografiadas sobre papel blanco).
 */
export async function imageToPng(file, { removeWhite = false } = {}) {
  const bmp = await createImageBitmap(file);
  const maxSide = 2000;
  const s = Math.min(1, maxSide / Math.max(bmp.width, bmp.height));
  const w = Math.round(bmp.width * s);
  const h = Math.round(bmp.height * s);
  const cv = document.createElement('canvas');
  cv.width = w;
  cv.height = h;
  const c = cv.getContext('2d');
  c.drawImage(bmp, 0, 0, w, h);
  if (removeWhite) {
    const img = c.getImageData(0, 0, w, h);
    const d = img.data;
    for (let i = 0; i < d.length; i += 4) {
      const lum = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      // Rampa suave entre 200 y 245 de luminancia para no dejar bordes duros
      const a = lum >= 245 ? 0 : lum <= 200 ? 1 : (245 - lum) / 45;
      d[i + 3] = Math.round(d[i + 3] * a);
    }
    c.putImageData(img, 0, 0);
  }
  const blob = await new Promise((res) => cv.toBlob(res, 'image/png'));
  return { bytes: new Uint8Array(await blob.arrayBuffer()), width: w, height: h };
}
