"""Escaneo de memoria en Linux leyendo /proc.

Sin módulos del kernel ni ptrace: solo /proc/<pid>/maps, /proc/<pid>/mem,
/proc/<pid>/exe y /proc/<pid>/environ. Como usuario normal se revisan tus
procesos; con root, todos.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .. import analisis
from ..modelo import Hallazgo, Resultado, bajar

PROC = Path("/proc")


@dataclass
class Mapa:
    inicio: int
    fin: int
    permisos: str
    ruta: str

    @property
    def tamano(self) -> int:
        return self.fin - self.inicio

    @property
    def ejecutable(self) -> bool:
        return "x" in self.permisos

    @property
    def escribible(self) -> bool:
        return "w" in self.permisos

    @property
    def anonimo(self) -> bool:
        # Memoria compartida anónima aparece como «/dev/zero (deleted)» o «/SYSV…».
        return self.ruta == "" or self.ruta.startswith(("[anon", "/dev/zero", "/SYSV", "[heap]", "[stack"))

    @property
    def especial(self) -> bool:
        return self.ruta in ("[vdso]", "[vsyscall]", "[vvar]", "[uprobes]")


def leer_maps(texto: str) -> list[Mapa]:
    out = []
    for linea in texto.splitlines():
        partes = linea.split(maxsplit=5)
        if len(partes) < 5:
            continue
        a, b = partes[0].split("-")
        ruta = partes[5] if len(partes) == 6 else ""
        out.append(Mapa(int(a, 16), int(b, 16), partes[1], ruta.strip()))
    return out


def _leer(ruta: Path, binario: bool = False):
    try:
        return ruta.read_bytes() if binario else ruta.read_text(errors="replace")
    except (OSError, PermissionError):
        return None


def _nombre(pid: int) -> str:
    comm = _leer(PROC / str(pid) / "comm")
    return comm.strip() if comm else str(pid)


def _leer_memoria(pid: int, direccion: int, n: int) -> bytes:
    try:
        with open(PROC / str(pid) / "mem", "rb", buffering=0) as f:
            f.seek(direccion)
            return f.read(n) or b""
    except (OSError, OverflowError, ValueError):
        return b""


def procesos() -> list[int]:
    return sorted(int(p.name) for p in PROC.iterdir() if p.name.isdigit())


def escanear_proceso(pid: int, res: Resultado, yara=None, volcar: Path | None = None, max_bytes: int = 64 << 20) -> None:
    base = PROC / str(pid)
    maps_txt = _leer(base / "maps")
    nombre = _nombre(pid)
    if maps_txt is None:
        res.procesos_sin_acceso.append((pid, nombre))
        return
    if not maps_txt:  # hilo del kernel
        return
    res.procesos_revisados += 1
    mapas = leer_maps(maps_txt)
    res.regiones_revisadas += len(mapas)
    modulos = {Path(m.ruta).name for m in mapas if m.ruta.startswith("/")}
    jit = analisis.es_proceso_jit(nombre, modulos)

    try:
        exe = os.readlink(base / "exe")
    except OSError:
        exe = ""

    def h(tipo, titulo, grav, detalle, mitre="", mapa: Mapa | None = None, evid="", vol=""):
        res.agregar(
            Hallazgo(
                tipo=tipo, titulo=titulo, gravedad=grav, pid=pid, proceso=nombre, detalle=detalle, mitre=mitre,
                direccion=mapa.inicio if mapa else None, tamano=mapa.tamano if mapa else None,
                proteccion=mapa.permisos if mapa else "", ruta=(mapa.ruta if mapa else exe), evidencia=evid, volcado=vol,
            )
        )

    # 1. El programa corre desde memoria (memfd) o su archivo fue borrado.
    if exe.startswith("/memfd:"):
        h("ejecutable-en-memoria", "El programa se ejecuta desde memoria (memfd)", "alta",
          f"El proceso no tiene archivo en disco: corre desde {exe}. Es la técnica típica del malware «sin archivos» en Linux.", "T1620")
    elif exe.endswith(" (deleted)"):
        h("ejecutable-borrado", "El archivo del programa fue borrado mientras corre", "media",
          f"{exe}. Puede ser una actualización a medias, pero también un implante que se borra para no dejar rastro.", "T1070.004")

    # 2. LD_PRELOAD: inyección de bibliotecas al arrancar.
    env = _leer(base / "environ", binario=True)
    if env:
        for var in env.split(b"\0"):
            if var.startswith(b"LD_PRELOAD="):
                valor = var.split(b"=", 1)[1].decode(errors="replace")
                if valor:
                    h("ld-preload", "Biblioteca inyectada con LD_PRELOAD", "media",
                      f"LD_PRELOAD={valor}. Fuerza a cargar código propio en el proceso; lo usan rootkits de usuario.", "T1574.006")

    # 3. Regiones ejecutables sospechosas.
    for m in mapas:
        if not m.ejecutable or m.especial:
            continue
        borrado = m.ruta.endswith(" (deleted)") and not m.anonimo
        memfd = m.ruta.startswith("/memfd:")
        if not (m.anonimo or borrado or memfd):
            continue
        datos = _leer_memoria(pid, m.inicio, min(m.tamano, 4096))
        if m.anonimo and analisis.todo_ceros(datos) and not m.escribible:
            continue
        elf = analisis.tiene_cabecera_elf(datos)
        if memfd or borrado:
            grav, tipo = ("alta", "biblioteca-en-memoria") if memfd else ("media", "biblioteca-borrada")
            titulo = "Código cargado desde memoria (memfd)" if memfd else "Código cargado desde un archivo ya borrado"
            detalle = f"Región ejecutable respaldada por {m.ruta}."
            mitre = "T1620"
        else:
            tipo = "memoria-anonima-ejecutable"
            grav = "alta" if m.escribible else "media"
            titulo = "Memoria ejecutable sin archivo" + (" y escribible (rwx)" if m.escribible else "")
            detalle = "Región anónima con permiso de ejecución: ahí suele vivir el código inyectado."
            mitre = "T1055"
            if elf:
                grav, titulo = "crítica", "Programa ELF completo cargado en memoria anónima"
                detalle = "Hay una cabecera ELF en memoria sin archivo: un binario cargado a mano (carga reflectiva)."
                mitre = "T1620"
            elif jit:
                grav = bajar(grav, 2)
                detalle += " El proceso usa un compilador JIT (navegador, Java, .NET, Node), así que puede ser normal."
        coincidencias = []
        vol = ""
        if yara is not None and yara.activo:
            coincidencias = yara.buscar(_leer_memoria(pid, m.inicio, min(m.tamano, max_bytes)))
            if coincidencias:
                grav = analisis.max_gravedad(grav, *(g for _, _, g in coincidencias))
                detalle += " Coincide con reglas YARA: " + ", ".join(f"{r} ({d})" if d else r for r, d, _ in coincidencias) + "."
        if volcar is not None and grav in ("crítica", "alta"):
            vol = _volcar(pid, m, volcar, max_bytes)
        h(tipo, titulo, grav, detalle, mitre, m, analisis.vista_previa(datos), vol)


def _volcar(pid: int, m: Mapa, carpeta: Path, max_bytes: int) -> str:
    carpeta.mkdir(parents=True, exist_ok=True)
    datos = _leer_memoria(pid, m.inicio, min(m.tamano, max_bytes))
    if not datos:
        return ""
    destino = carpeta / f"pid{pid}-0x{m.inicio:x}.bin"
    destino.write_bytes(datos)
    return str(destino)


def escanear(res: Resultado, pids: list[int] | None = None, yara=None, volcar: Path | None = None,
             progreso=None, cancelar=None, profundo: bool = False) -> None:
    """Misma firma que la de Windows. `profundo` todavía no aplica en Linux."""
    propio = os.getpid()
    lista = [p for p in (pids or procesos()) if p != propio]
    for i, pid in enumerate(lista):
        if cancelar is not None and cancelar():
            res.cancelado = True
            break
        if not (PROC / str(pid)).exists():
            continue
        if progreso is not None:
            progreso(i, len(lista), _nombre(pid))
        escanear_proceso(pid, res, yara, volcar)
    if progreso is not None:
        progreso(len(lista), len(lista), "")


def es_administrador() -> bool:
    return os.geteuid() == 0
