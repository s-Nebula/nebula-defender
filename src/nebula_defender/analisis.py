"""Reglas que no dependen del sistema operativo: cabeceras PE/ELF, vistas
previas, procesos con compilador JIT. Se prueban sin tocar memoria real."""

from __future__ import annotations

import re
import struct

from .modelo import GRAVEDADES

# Procesos que generan código en memoria (JIT) de forma legítima: navegadores,
# motores de JavaScript, .NET, Java. En ellos la memoria ejecutable sin archivo
# es normal y solo se reporta como «baja», salvo que haya algo más (cabecera PE,
# hilo que arranca allí, coincidencia YARA).
JIT_PROCESOS = {
    "chrome", "msedge", "msedgewebview2", "firefox", "brave", "opera", "vivaldi",
    "node", "deno", "bun", "electron", "code", "cursor", "slack", "discord",
    "teams", "ms-teams", "spotify", "java", "javaw", "powershell", "pwsh",
    "dotnet", "msbuild", "devenv", "searchhost", "widgets", "phoneexperiencehost",
    "webviewhost", "systemsettings", "startmenuexperiencehost", "msmpeng", "mssense", "chromium", "thunderbird", "obs64",
}
# Módulos que delatan un JIT dentro de cualquier proceso.
JIT_MODULOS = {
    "clr.dll", "coreclr.dll", "clrjit.dll", "mscorwks.dll", "jvm.dll",
    "v8.dll", "libcef.dll", "chakra.dll", "jscript9.dll", "msedge.dll",
    "chrome.dll", "xul.dll", "mozjs.dll", "libnode.so", "libjvm.so",
    "libmozjs", "libv8.so",
    # Linux: el JIT de expresiones regulares (PCRE2/sljit) y los trampolines de
    # libffi reservan bloques rwx de 64 KB en procesos normales (GTK, Qt).
    "libpcre2", "libpcre.so", "libffi.so", "libqt5qml", "libqt6qml", "libgjs", "libluajit",
}


def _base(nombre: str) -> str:
    n = nombre.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".bin"):
        if n.endswith(ext):
            n = n[: -len(ext)]
    return n


def es_proceso_jit(nombre: str, modulos: set[str] | None = None) -> bool:
    if _base(nombre) in JIT_PROCESOS:
        return True
    if modulos:
        bajos = {m.lower() for m in modulos}
        for jm in JIT_MODULOS:
            if jm in bajos or any(m.startswith(jm) for m in bajos):
                return True
    return False


def tiene_cabecera_pe(datos: bytes) -> bool:
    """MZ al inicio y una firma PE válida donde indica e_lfanew."""
    if len(datos) < 0x40 or datos[:2] != b"MZ":
        return False
    (e_lfanew,) = struct.unpack_from("<I", datos, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 4 > len(datos):
        return False
    return datos[e_lfanew : e_lfanew + 4] == b"PE\0\0"


def tiene_cabecera_pe_borrada(datos: bytes) -> bool:
    """Implantes que borran «MZ» para esconderse pero dejan la firma «PE»."""
    if len(datos) < 0x40 or datos[:2] == b"MZ":
        return False
    (e_lfanew,) = struct.unpack_from("<I", datos, 0x3C)
    return 0x40 <= e_lfanew <= 0x400 and e_lfanew + 4 <= len(datos) and datos[e_lfanew : e_lfanew + 4] == b"PE\0\0"


def tiene_cabecera_elf(datos: bytes) -> bool:
    return datos[:4] == b"\x7fELF"


_IMPRIMIBLE = re.compile(rb"[\x20-\x7e]{6,}")


def vista_previa(datos: bytes, n: int = 48) -> str:
    """Hex de los primeros bytes más las primeras cadenas legibles."""
    trozo = datos[:n]
    hx = " ".join(f"{b:02x}" for b in trozo)
    cadenas = [c.decode("ascii") for c in _IMPRIMIBLE.findall(datos[:4096])[:4]]
    if cadenas:
        return f"{hx}  |  cadenas: {' · '.join(cadenas)}"
    return hx


def todo_ceros(datos: bytes) -> bool:
    return not datos or datos.count(0) == len(datos)


# Parches conocidos al inicio de funciones de defensa (AMSI, ETW).
PARCHES_CONOCIDOS = [
    (b"\xb8\x57\x00\x07\x80\xc3", "mov eax, 0x80070057 (E_INVALIDARG); ret"),
    (b"\x31\xc0\xc3", "xor eax, eax; ret"),
    (b"\x33\xc0\xc3", "xor eax, eax; ret"),
    (b"\x48\x31\xc0\xc3", "xor rax, rax; ret"),
    (b"\xc3", "ret"),
    (b"\xc2\x14\x00", "ret 0x14"),
]


def describir_parche(remoto: bytes) -> str:
    for patron, texto in PARCHES_CONOCIDOS:
        if remoto.startswith(patron):
            return texto
    if remoto[:1] == b"\xe9" or remoto[:2] == b"\xff\x25" or remoto[:2] == b"\x48\xb8":
        return "salto a otra dirección (hook)"
    return "bytes distintos a los del sistema"


def max_gravedad(*gravedades: str) -> str:
    """La más grave de las dadas."""
    return min(gravedades, key=GRAVEDADES.index)


def contenidos_repetidos(cabezas: list[bytes], minimo: int = 3) -> dict[bytes, int]:
    """Inicios (64 bytes) que se repiten en `minimo` regiones o más. Un implante
    no se copia idéntico en muchas páginas; los trampolines del sistema sí."""
    cuenta: dict[bytes, int] = {}
    for c in cabezas:
        if not tiene_cabecera_pe(c):
            cuenta[c[:64]] = cuenta.get(c[:64], 0) + 1
    return {k: v for k, v in cuenta.items() if v >= minimo}


def descendientes(pares: list[tuple[int, int]], raiz: int) -> set[int]:
    """PIDs hijos (y nietos…) de `raiz`, a partir de pares (pid, padre). Sirve
    para no escanear nuestra propia ventana: WebView2 crea procesos hijos que
    muestran los hallazgos en pantalla."""
    hijos: dict[int, list[int]] = {}
    for pid, padre in pares:
        if pid != padre:
            hijos.setdefault(padre, []).append(pid)
    out, pila = set(), [raiz]
    while pila:
        for h in hijos.get(pila.pop(), []):
            if h not in out:
                out.add(h)
                pila.append(h)
    return out
