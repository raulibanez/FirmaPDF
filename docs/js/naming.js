// Nombres de archivo a partir del contenido del PDF.
// Port de _sanitizar_nombre, _aplicar_patron y _aplicar_plantilla de FirmaPDF.py.

export function sanitizeName(text) {
  let t = String(text ?? '').split(/\s+/).filter(Boolean).join(' ');
  t = t.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '');
  t = t.replace(/^[.\s]+|[.\s]+$/g, '');
  if (t.length > 120) t = t.slice(0, 120).trim();
  return t;
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Extrae la parte variable de un texto usando una frase con {NOMBRE}.
 * "acreditamos que {NOMBRE} ha asistido" -> lo que haya entre ambas partes.
 * Devuelve null si la frase no aparece.
 */
export function applyPattern(text, pattern) {
  if (!pattern || !/\{[^}]+\}/.test(pattern)) return text;
  const parts = pattern.split(/\{[^}]+\}/);
  const lastIsVar = parts[parts.length - 1].trim() === '';
  let re = '';
  parts.forEach((part, i) => {
    const words = part.split(/\s+/).filter(Boolean);
    if (words.length) re += words.map(escapeRe).join('\\s+');
    if (i < parts.length - 1) {
      // Si la variable va al final de la frase, se toma hasta el final de esa línea
      re += (i === parts.length - 2 && lastIsVar) ? '\\s*([^\\n]+)' : '\\s*([\\s\\S]+?)\\s*';
    }
  });
  const source = String(text).replace(/[^\S\n]+/g, ' ');
  const m = source.match(new RegExp(re, 'i'));
  if (m) return m[1].replace(/\s+/g, ' ').trim();
  return null;
}

export function applyTemplate(template, { nombre, original, pagina }) {
  let r = template || '{nombre}';
  r = r.replace(/\{nombre\}/gi, nombre ?? '');
  r = r.replace(/\{original\}/gi, original ?? '');
  r = r.replace(/\{pagina\}/gi, String(pagina ?? 1).padStart(4, '0'));
  return sanitizeName(r);
}

export function stripPdfExt(name) {
  return String(name).replace(/\.pdf$/i, '');
}

/** Asigna nombres únicos añadiendo " (2)", " (3)"... */
export function uniqueNames(names) {
  const used = new Set();
  return names.map((n) => {
    let out = n;
    let k = 2;
    while (used.has(out.toLowerCase())) out = `${n} (${k++})`;
    used.add(out.toLowerCase());
    return out;
  });
}
