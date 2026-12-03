// Entrega de resultados: descarga directa, ZIP o escritura en una carpeta local.

export const canPickFolder = typeof window.showDirectoryPicker === 'function';

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export function pdfBlob(bytes) {
  return new Blob([bytes], { type: 'application/pdf' });
}

export async function downloadZip(files, zipName, onProgress) {
  const zip = new window.JSZip();
  for (const f of files) zip.file(`${f.name}.pdf`, f.bytes, { binary: true });
  const blob = await zip.generateAsync(
    { type: 'blob', compression: 'STORE' },
    (m) => onProgress?.(m.percent / 100),
  );
  downloadBlob(blob, zipName);
}

async function exists(dir, name) {
  try { await dir.getFileHandle(name); return true; } catch { return false; }
}

/**
 * Escribe los PDF en una carpeta elegida por el usuario. No sobrescribe:
 * si ya existe un archivo con el mismo nombre añade " (2)", " (3)"...
 * @returns {folder, written}
 */
export async function saveToFolder(files, onProgress) {
  const dir = await window.showDirectoryPicker({ id: 'firmapdf-salida', mode: 'readwrite' });
  let written = 0;
  for (const f of files) {
    let name = `${f.name}.pdf`;
    let k = 2;
    while (await exists(dir, name)) name = `${f.name} (${k++}).pdf`;
    const fh = await dir.getFileHandle(name, { create: true });
    const w = await fh.createWritable();
    await w.write(f.bytes);
    await w.close();
    written++;
    onProgress?.(written / files.length);
  }
  return { folder: dir.name, written };
}
