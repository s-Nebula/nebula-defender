"""Buscar, descargar y verificar actualizaciones.

Al abrir la ventana se consulta un manifiesto pequeño en la web de Nebula
Auditor. No se envía nada del equipo: es una petición GET sin datos, como
abrir la página en un navegador.

Dos controles independientes protegen la descarga:
  1. el manifiesto (vestasecurity.date) solo puede apuntar a un release de
     github.com/s-Nebula/nebula-defender;
  2. el archivo descargado debe tener la huella SHA-256 que dice el manifiesto.
Quien controle uno solo de los dos sitios no puede colar un instalador.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from pathlib import Path

from . import __version__

MANIFIESTO = "https://vestasecurity.date/aplicaciones/nebula-defender/actualizacion.json"
ORIGEN_PERMITIDO = "https://github.com/s-Nebula/nebula-defender/releases/download/"
MAX_BYTES = 200 * 1024 * 1024
AGENTE = f"NebulaDefender/{__version__} (actualizaciones)"


class ErrorActualizacion(Exception):
    pass


def a_tupla(v: str) -> tuple[int, ...]:
    """'0.10.2' -> (0, 10, 2). Lo que no sea número se ignora ('0.3.0b1' -> (0, 3, 0))."""
    return tuple(int(x) for x in re.findall(r"\d+", v.split("-")[0].split("b")[0])[:4])


def es_mas_nueva(remota: str, local: str = __version__) -> bool:
    return a_tupla(remota) > a_tupla(local)


def _abrir(url: str, tiempo: float):
    req = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Cache-Control": "no-cache"})
    return urllib.request.urlopen(req, timeout=tiempo)  # noqa: S310 (solo https, validado antes)


def validar_manifiesto(m: object) -> dict:
    if not isinstance(m, dict):
        raise ErrorActualizacion("manifiesto con formato inválido")
    w = m.get("windows")
    if not isinstance(w, dict):
        raise ErrorActualizacion("el manifiesto no trae instalador para Windows")
    version, url, sha = m.get("version"), w.get("url"), str(w.get("sha256", "")).lower()
    if not isinstance(version, str) or not a_tupla(version):
        raise ErrorActualizacion("versión inválida en el manifiesto")
    if not isinstance(url, str) or not url.startswith(ORIGEN_PERMITIDO) or ".." in url:
        raise ErrorActualizacion("el manifiesto apunta a un sitio no autorizado")
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ErrorActualizacion("huella SHA-256 inválida en el manifiesto")
    notas = m.get("notas") if isinstance(m.get("notas"), list) else []
    return {
        "version": version,
        "fecha": str(m.get("fecha", ""))[:10],
        "url": url,
        "sha256": sha,
        "bytes": int(w.get("bytes") or 0),
        "notas": [str(n)[:300] for n in notas[:8]],
        "pagina": "https://vestasecurity.date/aplicaciones/nebula-defender/",
    }


def buscar(url: str = MANIFIESTO, tiempo: float = 10) -> dict | None:
    """Devuelve la actualización disponible, o None si ya está al día."""
    with _abrir(url, tiempo) as r:
        crudo = r.read(64 * 1024)
    info = validar_manifiesto(json.loads(crudo.decode("utf-8")))
    return info if es_mas_nueva(info["version"]) else None


def descargar(info: dict, carpeta: Path, progreso=None, cancelar=None, tiempo: float = 30) -> Path:
    """Descarga el instalador a `carpeta` y comprueba su huella. Si ya estaba
    descargado y verificado, no lo baja otra vez."""
    info = validar_manifiesto({"version": info["version"], "windows": info})
    carpeta.mkdir(parents=True, exist_ok=True)
    destino = carpeta / f"Nebula-Defender-{info['version']}-Instalador.exe"
    if destino.is_file() and huella(destino) == info["sha256"]:
        return destino
    parcial = destino.with_suffix(".parcial")
    h, total = hashlib.sha256(), 0
    try:
        with _abrir(info["url"], tiempo) as r, open(parcial, "wb") as f:
            esperado = int(r.headers.get("Content-Length") or info.get("bytes") or 0)
            while True:
                if cancelar and cancelar():
                    raise ErrorActualizacion("descarga cancelada")
                bloque = r.read(256 * 1024)
                if not bloque:
                    break
                total += len(bloque)
                if total > MAX_BYTES:
                    raise ErrorActualizacion("el archivo es demasiado grande")
                h.update(bloque)
                f.write(bloque)
                if progreso:
                    progreso(total, esperado)
        if h.hexdigest() != info["sha256"]:
            raise ErrorActualizacion("la huella del archivo descargado no coincide: se descartó")
        parcial.replace(destino)
        for viejo in carpeta.glob("Nebula-Defender-*-Instalador.exe"):
            if viejo != destino:
                viejo.unlink(missing_ok=True)
        return destino
    finally:
        parcial.unlink(missing_ok=True)


def huella(ruta: Path) -> str:
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1024 * 1024), b""):
            h.update(bloque)
    return h.hexdigest()
