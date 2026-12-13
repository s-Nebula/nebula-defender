"""Línea de comandos: nebula-defender escanear | simular | reglas."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import __version__
from .modelo import Resultado, _ahora

_COLOR = {"crítica": "\033[1;31m", "alta": "\033[31m", "media": "\033[33m", "baja": "\033[36m", "info": "\033[2m"}
_FIN = "\033[0m"


def _plataforma():
    if os.name == "nt":
        from .plataformas import windows as p
    elif sys.platform.startswith("linux"):
        from .plataformas import linux as p
    else:
        raise SystemExit("Nebula Defender funciona en Windows y Linux.")
    return p


def _usar_color(flujo) -> bool:
    if os.environ.get("NO_COLOR") or not hasattr(flujo, "isatty") or not flujo.isatty():
        return False
    if os.name == "nt":  # activar secuencias VT en la consola
        try:
            import ctypes

            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            modo = ctypes.c_ulong()
            if k.GetConsoleMode(h, ctypes.byref(modo)):
                k.SetConsoleMode(h, modo.value | 0x4)
        except OSError:
            return False
    return True


def imprimir(res: Resultado, minima: str, flujo=sys.stdout) -> None:
    from .modelo import GRAVEDADES

    color = _usar_color(flujo)
    tope = GRAVEDADES.index(minima)
    vistos = [h for h in res.ordenados() if h.orden <= tope]
    c = res.conteo()
    print(f"\nNebula Defender {__version__} · {res.procesos_revisados} procesos y {res.regiones_revisadas} regiones revisadas", file=flujo)
    print("Hallazgos: " + " · ".join(f"{g} {c[g]}" for g in GRAVEDADES if c[g]) if res.hallazgos else "Hallazgos: ninguno", file=flujo)
    if not vistos:
        print("\nNo se encontró nada sospechoso" + (f" de gravedad {minima} o mayor." if minima != "info" else "."), file=flujo)
    for h in vistos:
        etiqueta = f"[{h.gravedad.upper()}]"
        if color:
            etiqueta = _COLOR[h.gravedad] + etiqueta + _FIN
        print(f"\n{etiqueta} {h.titulo}", file=flujo)
        print(f"  proceso   {h.proceso} (PID {h.pid})" + (f"  ·  {h.ruta}" if h.ruta else ""), file=flujo)
        if h.direccion is not None:
            extra = f"  ·  {h.tamano:,} bytes".replace(",", ".") if h.tamano else ""
            print(f"  dirección 0x{h.direccion:x}{extra}" + (f"  ·  {h.proteccion}" if h.proteccion else ""), file=flujo)
        print(f"  qué es    {h.detalle}", file=flujo)
        if h.mitre:
            print(f"  ATT&CK    {h.mitre}", file=flujo)
        if h.evidencia:
            print(f"  evidencia {h.evidencia}", file=flujo)
        if h.volcado:
            print(f"  volcado   {h.volcado}", file=flujo)
    ocultos = len(res.hallazgos) - len(vistos)
    if ocultos:
        print(f"\n({ocultos} hallazgos de gravedad menor a {minima} no se muestran; usa --minima info para verlos.)", file=flujo)


def cmd_escanear(a) -> int:
    plat = _plataforma()
    if not plat.es_administrador():
        print("Aviso: sin permisos de administrador solo se revisan tus propios procesos.", file=sys.stderr)
    from .yara_motor import MotorYara

    yara = None if a.sin_yara else MotorYara([Path(r) for r in a.reglas] if a.reglas else None)
    if yara is not None and not yara.activo:
        print(f"Aviso: {yara.error}", file=sys.stderr)
    res = Resultado(yara=bool(yara and yara.activo), profundo=a.profundo)
    t0 = time.monotonic()
    plat.escanear(res, pids=a.pid or None, yara=yara, volcar=Path(a.volcar) if a.volcar else None, profundo=a.profundo)
    res.fin = _ahora()
    if a.json:
        datos = json.dumps(res.a_dict(__version__), ensure_ascii=False, indent=2)
        if a.json == "-":
            print(datos)
        else:
            Path(a.json).write_text(datos, encoding="utf-8")
    if a.json != "-":
        imprimir(res, a.minima)
        print(f"\nTiempo: {time.monotonic() - t0:.1f} s", end="")
        if res.procesos_sin_acceso:
            print(f"  ·  {len(res.procesos_sin_acceso)} procesos sin acceso (protegidos o de otro usuario)", end="")
        print()
        if a.json:
            print(f"Informe JSON: {a.json}")
    graves = sum(1 for h in res.hallazgos if h.gravedad in ("crítica", "alta"))
    return 2 if graves else 0


def cmd_simular(a) -> int:
    from . import simulador

    return simulador.correr(a.segundos)


def cmd_reglas(a) -> int:
    from .yara_motor import MotorYara

    m = MotorYara()
    for p in m.archivos:
        print(p)
    if not m.activo:
        print(f"Aviso: {m.error}", file=sys.stderr)
        return 1
    print(f"Reglas compiladas: {sum(1 for _ in m.reglas)}")
    return 0


def construir() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="nebula-defender",
        description="Nebula Defender: busca código inyectado en la memoria RAM (shellcode, implantes, process hollowing, AMSI parcheado). Solo lee: no cierra ni modifica nada.",
    )
    ap.add_argument("--version", action="version", version=f"nebula-defender {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("escanear", help="revisa la memoria de los procesos")
    e.add_argument("--pid", type=int, action="append", help="solo este proceso (se puede repetir)")
    e.add_argument("--json", metavar="ARCHIVO", help="guarda el informe en JSON («-» para la salida estándar)")
    e.add_argument("--volcar", metavar="CARPETA", help="copia a disco las regiones de gravedad alta o crítica")
    e.add_argument("--reglas", metavar="RUTA", action="append", help="reglas YARA propias (archivo o carpeta)")
    e.add_argument("--sin-yara", action="store_true", help="no usar reglas YARA")
    e.add_argument("--profundo", action="store_true",
                   help="pasa las reglas YARA por toda la memoria privada (más lento; solo Windows)")
    e.add_argument("--minima", choices=["crítica", "alta", "media", "baja", "info"], default="media",
                   help="gravedad mínima que se muestra (por defecto: media)")
    e.set_defaults(fn=cmd_escanear)

    s = sub.add_parser("simular", help="crea un proceso de prueba inofensivo para comprobar la detección")
    s.add_argument("--segundos", type=int, default=300)
    s.set_defaults(fn=cmd_simular)

    r = sub.add_parser("reglas", help="lista y comprueba las reglas YARA incluidas")
    r.set_defaults(fn=cmd_reglas)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = construir().parse_args(argv)
    return a.fn(a)
