# FirmaPDF

Separa, sella y firma documentos PDF **en tu navegador, sin subirlos a ningún sitio**.

### 👉 [Abrir FirmaPDF](https://raulibanez.github.io/FirmaPDF/)

![FirmaPDF](screenshot.png)

## Qué hace

- **Firma digital** con tu certificado (FNMT, DNIe o tarjeta) a través de [AutoFirma](https://firmaelectronica.gob.es/Home/Descargas.html), con sello visible.
- **Firma manuscrita** dibujada con el ratón, el dedo o un lápiz, o **firma con imagen** (PNG/JPG).
- **Separa** un PDF en varios documentos (cada 1, 2, 3… páginas).
- **Firma muchos PDF de una vez**: elige varios archivos o una carpeta.
- **Nombra cada archivo con su contenido**: un nombre, DNI o referencia que aparezca en el documento. Funciona también con PDF escaneados (OCR).

## Privacidad

Todo se hace en tu navegador. Los PDF no se envían a ningún servidor y la página tiene bloqueada cualquier conexión externa.
La firma digital la hace AutoFirma en tu propio ordenador: la web nunca ve tu certificado ni tu clave.

## Requisitos

- Un navegador actual: Chrome, Edge o Firefox.
- Para la firma digital: AutoFirma 1.8 o posterior instalado en el ordenador. En el móvil se puede usar la firma manuscrita o con imagen.

## Versión de escritorio (Windows)

La versión original en Python sigue disponible: [`FirmaPDF.py`](FirmaPDF.py), o el `.exe` en [Releases](../../releases).
Firma directamente con el almacén de certificados de Windows o con un archivo `.pfx`.

```
pip install -r requirements.txt
python FirmaPDF.py
```

## Desarrollo

La web está en [`docs/`](docs/): HTML y JavaScript sin paso de compilación, con las librerías incluidas en el repositorio (pdf.js, pdf-lib, Tesseract.js, JSZip y el `autoscript.js` oficial de AutoFirma).
Se publica sola con GitHub Pages (rama `main`, carpeta `/docs`).

Para probarla en local:

```
cd docs
python -m http.server 8000
```

## Licencia

MIT
