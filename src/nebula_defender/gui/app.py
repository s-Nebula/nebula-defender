"""Ventana de Nebula Defender para usuarios normales (pywebview + WebView2).

El escaneo corre en un hilo aparte; la interfaz (ui/) pregunta el estado
varias veces por segundo con `estado()` y pinta la barra de progreso.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path

from .. import __version__, explicar, informe_html
from ..modelo import Resultado, _ahora
from ..yara_motor import MotorYara

UI = Path(__file__).resolve().parent / "ui"
ENLACES_PERMITIDOS = ("https://vestasecurity.date/", "https://github.com/s-Nebula/")
MAX_HISTORIAL = 50


def carpeta_datos() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    d = Path(base) / "NebulaDefender" / "historial"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _plataforma():
    if os.name == "nt":
        from ..plataformas import windows as p
    else:
        from ..plataformas import linux as p
    return p


def _comando_simulador() -> list[str]:
    """El simulador corre en otro proceso: el .exe de consola que va al lado,
    o Python si estamos en desarrollo."""
    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).with_name("nebula-defender.exe")), "simular", "--segundos", "120"]
    return [sys.executable, "-m", "nebula_defender", "simular", "--segundos", "120"]


class Api:
    """Métodos que la interfaz llama con window.pywebview.api.<método>()."""

    def __init__(self) -> None:
        self.ventana = None
        self._lock = threading.Lock()
        self._cancelar = threading.Event()
        self._hilo: threading.Thread | None = None
        self._yara: MotorYara | None = None
        self._ultimo: dict | None = None
        self._estado = {"fase": "inactivo"}

    # ---------- información ----------
    def info(self) -> dict:
        plat = _plataforma()
        return {
            "version": __version__,
            "admin": plat.es_administrador(),
            "yara": self._motor().activo,
            "windows": os.name == "nt",
            "ultimo": self._resumen_ultimo(),
        }

    def _motor(self) -> MotorYara:
        if self._yara is None:
            self._yara = MotorYara()
        return self._yara

    # ---------- escaneo ----------
    def iniciar(self, modo: str) -> bool:
        if modo not in ("rapida", "profunda", "prueba"):
            return False
        with self._lock:
            if self._hilo and self._hilo.is_alive():
                return False
            self._cancelar.clear()
            self._estado = {"fase": "preparando", "modo": modo, "hechos": 0, "total": 0, "proceso": "",
                            "graves": 0, "inicio": time.time()}
            self._hilo = threading.Thread(target=self._trabajar, args=(modo,), daemon=True)
            self._hilo.start()
        return True

    def cancelar(self) -> None:
        self._cancelar.set()

    def estado(self) -> dict:
        with self._lock:
            e = dict(self._estado)
        if "inicio" in e:
            e["segundos"] = round(time.time() - e["inicio"], 1)
        return e

    def _progreso(self, hechos: int, total: int, nombre: str, res: Resultado) -> None:
        with self._lock:
            self._estado.update(fase="escaneando", hechos=hechos, total=total, proceso=nombre,
                                graves=sum(1 for h in res.hallazgos if h.gravedad in ("crítica", "alta")))

    def _trabajar(self, modo: str) -> None:
        sim = None
        try:
            plat = _plataforma()
            yara = self._motor()
            res = Resultado(yara=yara.activo, profundo=(modo == "profunda"))
            pids = None
            if modo == "prueba":
                sim = self._lanzar_simulador()
                pids = [sim.pid]
            plat.escanear(res, pids=pids, yara=yara if yara.activo else None,
                          progreso=lambda a, b, n: self._progreso(a, b, n, res),
                          cancelar=self._cancelar.is_set, profundo=(modo == "profunda"))
            res.fin = _ahora()
            datos = res.a_dict(__version__)
            datos["modo"] = modo
            if modo == "prueba":
                datos["prueba_superada"] = any(h["gravedad"] == "crítica" for h in datos["hallazgos"])
            else:
                self._guardar_historial(datos)
            self._ultimo = datos
            with self._lock:
                self._estado.update(fase="terminado", resultado=explicar.resultado(datos))
        except Exception as e:  # se muestra en la ventana en vez de cerrarla
            with self._lock:
                self._estado.update(fase="error", error=f"{type(e).__name__}: {e}")
        finally:
            if sim is not None:
                sim.kill()
                sim.wait()

    def _lanzar_simulador(self) -> subprocess.Popen:
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        p = subprocess.Popen(_comando_simulador(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                             encoding="utf-8", errors="replace", env=env, creationflags=flags)
        limite = time.time() + 20
        for linea in p.stdout:  # espera a que el simulador diga que está listo
            if "PID" in linea or time.time() > limite:
                break
        time.sleep(0.4)
        return p

    # ---------- historial ----------
    def _guardar_historial(self, datos: dict) -> None:
        d = carpeta_datos()
        nombre = datetime.now().strftime("%Y%m%d-%H%M%S") + ".json"
        (d / nombre).write_text(json.dumps(datos, ensure_ascii=False), encoding="utf-8")
        for viejo in sorted(d.glob("*.json"))[:-MAX_HISTORIAL]:
            viejo.unlink(missing_ok=True)

    def historial(self) -> list[dict]:
        out = []
        for f in sorted(carpeta_datos().glob("*.json"), reverse=True):
            try:
                d = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            out.append({"id": f.stem, "inicio": d.get("inicio", ""), "modo": d.get("modo", "rapida"),
                        "cancelado": d.get("cancelado", False), "conteo": d.get("conteo", {}),
                        "procesos": d.get("procesos_revisados", 0), "veredicto": explicar.veredicto(d.get("conteo", {}))})
        return out

    def ver(self, id_: str) -> dict | None:
        f = carpeta_datos() / f"{Path(id_).name}.json"
        if not f.is_file():
            return None
        datos = json.loads(f.read_text(encoding="utf-8"))
        self._ultimo = datos
        return explicar.resultado(datos)

    def borrar_historial(self) -> int:
        n = 0
        for f in carpeta_datos().glob("*.json"):
            f.unlink(missing_ok=True)
            n += 1
        return n

    def _resumen_ultimo(self) -> dict | None:
        h = self.historial()
        return h[0] if h else None

    # ---------- informes y enlaces ----------
    def guardar_informe(self, formato: str = "html") -> str:
        if not self._ultimo or self.ventana is None:
            return ""
        import webview

        sello = datetime.now().strftime("%Y-%m-%d-%H%M")
        ext = "json" if formato == "json" else "html"
        tipos = ("Informe JSON (*.json)",) if ext == "json" else ("Informe para leer (*.html)",)
        ruta = self.ventana.create_file_dialog(webview.SAVE_DIALOG, save_filename=f"informe-nebula-defender-{sello}.{ext}",
                                               file_types=tipos)
        if not ruta:
            return ""
        ruta = ruta[0] if isinstance(ruta, (list, tuple)) else ruta
        if ext == "json":
            texto = json.dumps(self._ultimo, ensure_ascii=False, indent=2)
        else:
            texto = informe_html.generar(explicar.resultado(self._ultimo))
        Path(ruta).write_text(texto, encoding="utf-8")
        return str(ruta)

    def abrir_enlace(self, url: str) -> bool:
        if isinstance(url, str) and url.startswith(ENLACES_PERMITIDOS):
            webbrowser.open(url)
            return True
        return False


def main() -> int:
    import webview

    api = Api()
    api.ventana = webview.create_window(
        "Nebula Defender", str(UI / "index.html"), js_api=api, width=1080, height=740, min_size=(900, 620),
        background_color="#0E1014",
    )
    webview.start(http_server=True, private_mode=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
