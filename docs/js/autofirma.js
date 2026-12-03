// Firma con AutoFirma (aplicación oficial instalada en el equipo).
//
// Se usa el autoscript.js oficial del Gobierno de España. En escritorio se
// comunica con AutoFirma por un WebSocket local (wss://127.0.0.1): los PDF
// no pasan por ningún servidor. El lote se firma en local (localBatchProcess)
// eligiendo el certificado una sola vez.

const MIN_VERSION = '1.8';
const MAX_BATCH_BYTES = 12 * 1024 * 1024; // por envío a AutoFirma
const MAX_BATCH_DOCS = 40;

export const AUTOFIRMA_URL = 'https://firmaelectronica.gob.es/Home/Descargas.html';

export class AutoFirmaError extends Error {
  constructor(kind, message, detail) {
    super(message);
    this.kind = kind; // 'cancelled' | 'not-found' | 'version' | 'mobile' | 'failed'
    this.detail = detail;
  }
}

let loaded = false;

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src;
    s.onload = resolve;
    s.onerror = () => reject(new Error('No se pudo cargar autoscript.js'));
    document.head.appendChild(s);
  });
}

export function isMobile() {
  return /Android|iPhone|iPad|iPod/i.test(navigator.userAgent)
    || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
}

async function ensureLoaded() {
  if (isMobile()) {
    throw new AutoFirmaError('mobile',
      'La firma con certificado necesita AutoFirma en un ordenador. En el móvil AutoFirma enviaría los documentos a un servidor intermedio, y esta web no lo permite.');
  }
  if (loaded) return window.AutoScript;
  if (!window.AutoScript) await loadScript(new URL('../vendor/autofirma/autoscript.js', import.meta.url).href);
  const AS = window.AutoScript;
  // Interfaz propia: se desactivan los diálogos de autoscript
  try {
    window.SupportDialog?.enableSupportDialog(false);
  } catch { /* versiones antiguas */ }
  AS.setLocale?.('es_ES');
  AS.setMinimumClientVersion(MIN_VERSION);
  AS.setStickySignatory(true);
  AS.setAppName?.('FirmaPDF');
  AS.cargarAppAfirma();
  loaded = true;
  return AS;
}

function toAutoFirmaError(type, message, code) {
  const t = String(type || '');
  const m = String(message || '');
  if (/Cancel/i.test(t) || /cancel/i.test(m)) {
    return new AutoFirmaError('cancelled', 'Has cancelado la firma en AutoFirma. No se ha firmado ningún documento de este envío.');
  }
  if (/ApplicationNotFound|Timeout/i.test(t)) {
    return new AutoFirmaError('not-found',
      'No se ha podido conectar con AutoFirma. Comprueba que está instalado y que el navegador tiene permiso para abrirlo.', `${t} ${code || ''}`.trim());
  }
  if (/versi[oó]n|version|actualiz/i.test(m)) {
    return new AutoFirmaError('version',
      `Tu AutoFirma es demasiado antiguo. Instala la versión ${MIN_VERSION} o posterior.`, m);
  }
  return new AutoFirmaError('failed', `AutoFirma no ha podido firmar: ${m || t || 'error desconocido'}`, `${t} ${code || ''}`.trim());
}

// ── Base64 rápido para binarios grandes ───────────────────────────────────

export function bytesToB64(bytes) {
  let s = '';
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) s += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  return btoa(s);
}

export function b64ToBytes(b64) {
  const clean = String(b64).replace(/[\s\r\n]/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const PADES_PARAMS = 'signReason=Documento firmado digitalmente';

function signOne(AS, bytes) {
  return new Promise((resolve, reject) => {
    AS.sign(bytesToB64(bytes), 'SHA256withRSA', 'PAdES', PADES_PARAMS,
      (signatureB64) => {
        try { resolve(b64ToBytes(signatureB64)); } catch (e) { reject(toAutoFirmaError('', e.message)); }
      },
      (type, message, code) => reject(toAutoFirmaError(type, message, code)));
  });
}

function signBatch(AS, docs) {
  return new Promise((resolve, reject) => {
    AS.setLocalBatchProcess(true);
    AS.createBatch('SHA256withRSA', 'PAdES', 'sign', PADES_PARAMS);
    docs.forEach((d, i) => AS.addDocumentToBatch(`d${i}`, bytesToB64(d.bytes)));
    AS.signBatchProcess(true, null, null, null,
      (result) => {
        let r = result;
        if (typeof r === 'string') {
          try { r = JSON.parse(r); } catch { /* se trata abajo */ }
        }
        if (!r || !Array.isArray(r.signs)) {
          reject(new AutoFirmaError('version',
            `AutoFirma no ha devuelto los documentos firmados. Instala la versión ${MIN_VERSION} o posterior.`));
          return;
        }
        const out = docs.map(() => null);
        for (const s of r.signs) {
          const idx = Number(String(s.id).replace(/^d/, ''));
          if (Number.isInteger(idx) && s.signature) out[idx] = b64ToBytes(s.signature);
        }
        const failed = out.findIndex((x) => !x);
        if (failed >= 0) {
          const info = r.signs.find((s) => s.id === `d${failed}`);
          reject(new AutoFirmaError('failed',
            `AutoFirma no ha firmado «${docs[failed].name}»${info?.description ? `: ${info.description}` : '.'}`));
          return;
        }
        resolve(out);
      },
      (type, message, code) => reject(toAutoFirmaError(type, message, code)));
  });
}

function groupForBatches(docs) {
  const groups = [];
  let cur = [];
  let size = 0;
  for (const d of docs) {
    if (cur.length && (size + d.bytes.length > MAX_BATCH_BYTES || cur.length >= MAX_BATCH_DOCS)) {
      groups.push(cur);
      cur = [];
      size = 0;
    }
    cur.push(d);
    size += d.bytes.length;
  }
  if (cur.length) groups.push(cur);
  return groups;
}

/**
 * Firma digitalmente una lista de PDF.
 * @param docs  [{name, bytes}]
 * @param onProgress (done, total, phase)
 * @returns Uint8Array[] en el mismo orden
 */
export async function signWithAutoFirma(docs, onProgress) {
  const AS = await ensureLoaded();
  onProgress?.(0, docs.length, 'connecting');
  if (docs.length === 1) {
    const signed = await signOne(AS, docs[0].bytes);
    onProgress?.(1, 1, 'done');
    return [signed];
  }
  const results = [];
  for (const group of groupForBatches(docs)) {
    const signed = await signBatch(AS, group);
    results.push(...signed);
    onProgress?.(results.length, docs.length, 'signing');
  }
  return results;
}
