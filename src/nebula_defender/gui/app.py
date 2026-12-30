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

from .. import __version__, actualizar, explicar, informe_html
from ..modelo import Resultado, _ahora
from ..yara_motor import MotorYara

UI = Path(__file__).resolve().parent / "ui"
ENLACES_PERMITIDOS = ("https://vestasecurity.date/", "https://github.com/s-Nebula/")
MAX_HISTORIAL = 50
AUMID = "FORBIDDEN.NebulaDefender"  # el mismo que pone el instalador en el acceso del menú Inicio


def notificar(titulo: str, texto: str) -> None:
    """Notificación de Windows (la que sale abajo a la derecha). Usa PowerShell
    de Windows para no cargar librerías de WinRT; si falla, no pasa nada."""
    if os.name != "nt":
        return
    import base64
    from xml.sax.saxutils import escape

    xml = (f"<toast><visual><binding template='ToastGeneric'><text>{escape(titulo)}</text>"
           f"<text>{escape(texto)}</text></binding></visual></toast>")
    ps = ("[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]>$null;"
          "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]>$null;"
          "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;$x.LoadXml('" + xml.replace("'", "''") + "');"
          "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('" + AUMID + "')"
          ".Show([Windows.UI.Notifications.ToastNotification]::new($x))")
    try:
        subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                          "-EncodedCommand", base64.b64encode(ps.encode("utf-16-le")).decode()],
                         creationflags=0x08000000, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def carpeta_base() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "NebulaDefender"


def carpeta_datos() -> Path:
    d = carpeta_base() / "historial"
    d.mkdir(parents=True, exist_ok=True)
    return d


def leer_ajustes() -> dict:
    try:
        a = json.loads((carpeta_base() / "ajustes.json").read_text(encoding="utf-8"))
        return a if isinstance(a, dict) else {}
    except (OSError, ValueError):
        return {}


def guardar_ajustes(a: dict) -> None:
    carpeta_base().mkdir(parents=True, exist_ok=True)
    (carpeta_base() / "ajustes.json").write_text(json.dumps(a), encoding="utf-8")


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
        self._act = {"fase": "inactivo"}  # buscando · al_dia · descargando · lista · error · apagado
        self._hilo_act: threading.Thread | None = None

    # ---------- información ----------
    def info(self) -> dict:
        plat = _plataforma()
        return {
            "version": __version__,
            "admin": plat.es_administrador(),
            "yara": self._motor().activo,
            "windows": os.name == "nt",
            "ultimo": self._resumen_ultimo(),
            "auto_actualizar": self._auto_actualizar(),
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

    # ---------- actualizaciones ----------
    def _auto_actualizar(self) -> bool:
        return leer_ajustes().get("auto_actualizar", True)

    def ajustar_actualizaciones(self, activo: bool) -> bool:
        a = leer_ajustes()
        a["auto_actualizar"] = bool(activo)
        guardar_ajustes(a)
        if activo:
            self.buscar_actualizacion()
        return bool(activo)

    def buscar_actualizacion(self, manual: bool = False) -> bool:
        """Busca y, si hay una versión nueva, la descarga en segundo plano.
        Se llama al abrir la ventana (si está activado) o desde «Acerca de»."""
        if not manual and not self._auto_actualizar():
            with self._lock:
                self._act = {"fase": "apagado"}
            return False
        with self._lock:
            if self._hilo_act and self._hilo_act.is_alive():
                return False
            self._act = {"fase": "buscando"}
            self._hilo_act = threading.Thread(target=self._trabajar_actualizacion, daemon=True)
            self._hilo_act.start()
        return True

    def _trabajar_actualizacion(self) -> None:
        try:
            info = actualizar.buscar()
            if info is None:
                with self._lock:
                    self._act = {"fase": "al_dia", "version": __version__}
                return
            publico = {k: info[k] for k in ("version", "fecha", "notas", "bytes")}
            with self._lock:
                self._act = {"fase": "descargando", "hechos": 0, "total": info["bytes"], **publico}
            if os.name != "nt":  # el instalador es solo para Windows
                with self._lock:
                    self._act = {"fase": "disponible", **publico}
                return

            def prog(hechos: int, total: int) -> None:
                with self._lock:
                    self._act.update(hechos=hechos, total=total)

            ruta = actualizar.descargar(info, carpeta_base() / "actualizaciones", progreso=prog)
            with self._lock:
                self._act = {"fase": "lista", "ruta": str(ruta), **publico}
            notificar(f"Nebula Defender {info['version']} está lista",
                      "Se descargó y se verificó la actualización. Ábrela desde la ventana con «Instalar ahora».")
        except Exception as e:  # sin internet, web caída, etc.: no molesta al usuario
            with self._lock:
                self._act = {"fase": "error", "error": f"{type(e).__name__}: {e}"}

    def estado_actualizacion(self) -> dict:
        with self._lock:
            e = dict(self._act)
        e.pop("ruta", None)
        return e

    def instalar_actualizacion(self) -> bool:
        """Abre el instalador ya verificado en modo silencioso y cierra la
        ventana. El instalador reemplaza los archivos y vuelve a abrir el programa."""
        with self._lock:
            ruta = self._act.get("ruta") if self._act.get("fase") == "lista" else None
        if not ruta or os.name != "nt" or not Path(ruta).is_file():
            return False
        if self._hilo and self._hilo.is_alive():
            return False  # no interrumpir una revisión
        subprocess.Popen([ruta, "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS", "/ACTUALIZAR=1"],
                         creationflags=0x00000008 | 0x00000200, close_fds=True)  # DETACHED_PROCESS | NEW_PROCESS_GROUP
        if self.ventana is not None:
            threading.Timer(0.3, self.ventana.destroy).start()
        return True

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


def _carpeta_webview() -> str:
    """Perfil persistente y propio de WebView2.

    Antes se abría con `private_mode=True`, que crea un entorno WebView2 nuevo en un
    temporal y lo destruye al cerrar: cada apertura paga ese coste y, con la app
    elevada por UAC, esa rotación de perfil es la causa más probable del cuelgue
    intermitente al iniciar. Reutilizar una carpeta propia (no la de tu navegador
    Edge) hace el arranque constante y evita ese problema."""
    d = carpeta_base() / "webview"
    d.mkdir(parents=True, exist_ok=True)
    return str(d)


def main() -> int:
    import webview

    if os.name == "nt":  # agrupa la ventana con el acceso directo y permite notificaciones de Windows
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(AUMID)

    api = Api()
    api.ventana = webview.create_window(
        "Nebula Defender", str(UI / "index.html"), js_api=api, width=1080, height=740, min_size=(900, 620),
        background_color="#0E1014",
    )
    arranque = dict(http_server=True, private_mode=False, storage_path=_carpeta_webview())
    if os.name == "nt":  # fija el backend Edge WebView2 para no caer en un respaldo lento
        arranque["gui"] = "edgechromium"
    webview.start(**arranque)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
