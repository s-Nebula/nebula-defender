"""Escaneo de memoria en Windows, desde modo usuario y de solo lectura.

Busca las huellas que deja el código inyectado:
  1. Memoria privada ejecutable (shellcode, implantes de C2).
  2. Programas PE completos cargados a mano en memoria (carga reflectiva).
  3. Process hollowing: la imagen del proceso no es la de su archivo.
  4. Hilos que arrancan en memoria sin archivo detrás.
  5. AMSI y ETW parcheados en memoria para cegar a los antivirus.
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

from .. import analisis
from ..modelo import Hallazgo, Resultado, bajar
from . import win_api as w

# Procesos que ni con administrador se pueden leer (protegidos por el kernel).
_ESPERADOS_SIN_ACCESO = {"system", "registry", "secure system", "memory compression", "smss.exe", "csrss.exe",
                         "wininit.exe", "services.exe", "msmpeng.exe", "nissrv.exe", "lsaiso.exe", "lsass.exe",
                         "sgrmbroker.exe", "mssense.exe", "securityhealthservice.exe"}

# Funciones de defensa que el malware parchea para no ser visto.
_FUNCIONES_DEFENSA = [
    ("amsi.dll", "AmsiScanBuffer", "AMSI (escaneo de scripts)"),
    ("amsi.dll", "AmsiOpenSession", "AMSI (escaneo de scripts)"),
    ("ntdll.dll", "EtwEventWrite", "ETW (registro de eventos)"),
    ("ntdll.dll", "NtTraceEvent", "ETW (registro de eventos)"),
]


def es_administrador() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def _referencias_defensa() -> list[tuple[str, str, str, int, bytes]]:
    """Bytes originales (de nuestro propio proceso) de cada función vigilada."""
    out = []
    for dll, fn, desc in _FUNCIONES_DEFENSA:
        dir_ = w.funcion_local(dll, fn)
        if dir_:
            out.append((dll, fn, desc, dir_, ctypes.string_at(dir_, 16)))
    return out


def escanear(res: Resultado, pids: list[int] | None = None, yara=None, volcar: Path | None = None,
             max_bytes: int = 64 << 20, progreso=None, cancelar=None, profundo: bool = False) -> None:
    """`progreso(hechos, total, nombre)` se llama antes de cada proceso; si
    `cancelar()` devuelve True se detiene. `profundo` pasa las reglas YARA por
    toda la memoria privada legible, no solo por las regiones sospechosas."""
    w.activar_sedebug()
    propio = os.getpid()
    todos = w.procesos()
    # Si se piden PIDs concretos (p. ej. el simulador, que es hijo nuestro) no se
    # excluyen los descendientes; en un escaneo completo sí.
    excluir = {0, 4, propio} | (set() if pids else analisis.descendientes([(p.pid, p.padre) for p in todos], propio))
    if pids:
        todos = [p for p in todos if p.pid in set(pids)]
    todos = [p for p in todos if p.pid not in excluir]
    hilos = w.hilos()
    referencias = _referencias_defensa()
    bases_locales = {}
    for dll, *_ in referencias:
        h_mod = w.k32.GetModuleHandleW(dll)
        if h_mod:
            bases_locales[dll] = h_mod
    for i, p in enumerate(todos):
        if cancelar is not None and cancelar():
            res.cancelado = True
            break
        if progreso is not None:
            progreso(i, len(todos), p.nombre)
        _escanear_proceso(p, res, hilos.get(p.pid, []), referencias, bases_locales, yara, volcar, max_bytes,
                          profundo, cancelar)
    if progreso is not None:
        progreso(len(todos), len(todos), "")


def _escanear_proceso(p: w.Proceso, res: Resultado, tids: list[int], referencias, bases_locales, yara, volcar, max_bytes,
                      profundo: bool = False, cancelar=None) -> None:
    h = w.abrir(p.pid)
    if not h:
        res.procesos_sin_acceso.append((p.pid, p.nombre))
        return
    try:
        res.procesos_revisados += 1
        wow64 = w.es_wow64(h)
        mods = w.modulos(p.pid)
        nombres_mod = {m[0].lower() for m in mods}
        jit = analisis.es_proceso_jit(p.nombre, nombres_mod)
        ruta = w.ruta_imagen(h)
        regiones = w.regiones(h)
        res.regiones_revisadas += len(regiones)
        marcadas: dict[int, Hallazgo] = {}  # base de asignación → hallazgo

        def nuevo(tipo, titulo, grav, detalle, mitre, region: w.Region | None = None, evid="", vol="", dir_=None):
            hz = Hallazgo(tipo=tipo, titulo=titulo, gravedad=grav, pid=p.pid, proceso=p.nombre, detalle=detalle,
                          mitre=mitre, direccion=dir_ if dir_ is not None else (region.base if region else None),
                          tamano=region.tamano if region else None,
                          proteccion=w.proteccion_texto(region.proteccion) if region else "", ruta=ruta,
                          evidencia=evid, volcado=vol)
            res.agregar(hz)
            return hz

        # 1 y 2. Memoria ejecutable que no pertenece a ningún archivo.
        candidatas = []
        for r in regiones:
            if not r.ejecutable or r.tipo == w.MEM_IMAGE:
                continue
            cabeza = w.leer(h, r.base, min(r.tamano, 4096))
            if analisis.todo_ceros(cabeza) and not r.rwx:
                continue
            candidatas.append((r, cabeza))
        repetidas = analisis.contenidos_repetidos([c for _, c in candidatas])
        for r, cabeza in candidatas:
            if r.base != r.base_asignacion and not analisis.tiene_cabecera_pe(cabeza):
                inicio = w.leer(h, r.base_asignacion, 4096)
            else:
                inicio = cabeza
            pe = analisis.tiene_cabecera_pe(cabeza) or analisis.tiene_cabecera_pe(inicio)
            pe_borrado = analisis.tiene_cabecera_pe_borrada(inicio)
            compartida = r.tipo == w.MEM_MAPPED
            if pe or pe_borrado:
                tipo, grav, mitre = "pe-en-memoria", "crítica", "T1620"
                titulo = "Programa (PE) cargado a mano en memoria" + (" con la cabecera borrada" if pe_borrado else "")
                detalle = ("Hay un ejecutable completo en memoria que no viene de ningún archivo: es la carga reflectiva que usan "
                           "Cobalt Strike, Meterpreter y otros implantes.")
            else:
                tipo = "memoria-compartida-ejecutable" if compartida else "memoria-privada-ejecutable"
                # Una región ejecutable sin archivo, POR SÍ SOLA, es una señal DÉBIL: en
                # Windows la generan muchos procesos legítimos (los efectos de audio que
                # carga audiodg, apps UWP como RuntimeBroker o LockApp, compiladores JIT),
                # y que sea RWX no basta para afirmar que hay un ataque. Por eso el
                # hallazgo «a secas» se queda en «media» como mucho. Lo que de verdad
                # delata un implante —una cabecera PE (arriba, crítica), un hilo que
                # arranca en esta región (paso 4, que la vuelve a subir) o una firma YARA—
                # es lo que eleva la gravedad; sin esa corroboración no se grita «ataque».
                if compartida:
                    grav = "baja"  # memoria compartida ejecutable: casi siempre benigna
                else:
                    grav = "media" if r.rwx else "baja"
                titulo = ("Memoria compartida ejecutable" if compartida else "Memoria ejecutable sin archivo") + (
                    " y escribible (RWX)" if r.rwx else "")
                detalle = ("Región con permiso de ejecución que no pertenece a ninguna DLL ni EXE. Por sí sola no es "
                           "concluyente: el código inyectado suele dejar además un hilo arrancando aquí, una cabecera PE "
                           "o una firma conocida. Sin eso, en Windows casi siempre es memoria legítima (audio, apps del "
                           "sistema, JIT).")
                mitre = "T1055"
                if jit:
                    grav = bajar(grav, 2)
                    detalle += " Además el proceso tiene un compilador JIT (navegador, .NET, Java, Node): es esperable."
                elif cabeza[:64] in repetidas:
                    grav = bajar(grav, 2)
                    detalle += (f" Hay {repetidas[cabeza[:64]]} regiones con el mismo contenido en este proceso: es el patrón de "
                                "los trampolines que genera el propio sistema, no de un implante.")
            datos_yara = b""
            if yara is not None and yara.activo:
                datos_yara = w.leer(h, r.base, min(r.tamano, max_bytes))
                coinc = yara.buscar(datos_yara)
                if coinc:
                    grav = analisis.max_gravedad(grav, *(g for _, _, g in coinc))
                    detalle += " Coincide con reglas YARA: " + ", ".join(f"{a} ({b})" if b else a for a, b, _ in coinc) + "."
            vol = _volcar(h, p.pid, r, volcar, max_bytes, datos_yara) if volcar is not None and grav in ("crítica", "alta") else ""
            marcadas[r.base_asignacion] = nuevo(tipo, titulo, grav, detalle, mitre, r, analisis.vista_previa(cabeza), vol)

        # 3. Process hollowing (solo procesos de 64 bits: el PEB de 32 es otro).
        if not wow64:
            base = w.base_imagen_peb(h)
            if base:
                r = w.region_de(h, base)
                if r is None or r.tipo != w.MEM_IMAGE:
                    nuevo("process-hollowing", "La imagen del proceso no viene de un archivo (process hollowing)", "crítica",
                          f"El PEB dice que el programa está en 0x{base:x}, pero esa memoria no es la imagen de ningún archivo. "
                          f"Alguien vació «{p.nombre}» y metió otro código en su lugar.", "T1055.012", r, dir_=base)
                else:
                    mapeado = w.archivo_mapeado(h, base)
                    nativa = w.ruta_imagen(h, nativa=True)
                    if mapeado and nativa and mapeado.lower() != nativa.lower():
                        nuevo("imagen-sustituida", "La imagen en memoria es de otro archivo", "alta",
                              f"El proceso dice ser {nativa}, pero en memoria corre {mapeado}. Puede ser process doppelgänging, "
                              "herpaderping o ghosting.", "T1055.013", r, dir_=base)

        # 4. Hilos que arrancan fuera de cualquier módulo.
        for tid in tids:
            inicio = w.inicio_hilo(tid)
            if not inicio:
                continue
            r = w.region_de(h, inicio)
            if r is None or r.tipo == w.MEM_IMAGE or r.estado != w.MEM_COMMIT:
                continue
            previo = marcadas.get(r.base_asignacion)
            grav = "media" if jit and not previo else "alta"
            detalle = (f"El hilo {tid} arrancó en 0x{inicio:x}, memoria {w.proteccion_texto(r.proteccion)} sin archivo detrás. "
                       "Es la forma más común de ejecutar código inyectado (CreateRemoteThread).")
            if previo:
                detalle += f" Es la misma región del hallazgo «{previo.titulo}»."
                # Un hilo vivo dentro de una región sin archivo es la corroboración fuerte
                # que faltaba: eleva ese hallazgo a alta, o a crítica si además la región
                # es escribible (RWX), el patrón clásico del shellcode inyectado.
                if previo.orden > 0:
                    previo.gravedad = "crítica" if r.rwx else "alta"
            nuevo("hilo-sin-modulo", "Hilo que arranca en memoria sin archivo", grav, detalle, "T1055", r,
                  analisis.vista_previa(w.leer(h, inicio, 64)), dir_=inicio)

        # 5. AMSI y ETW parcheados.
        if not wow64 and referencias:
            bases_remotas = {m[0].lower(): m[1] for m in mods}
            for dll, fn, desc, dir_, original in referencias:
                base_rem = bases_remotas.get(dll)
                if not base_rem or base_rem != bases_locales.get(dll):
                    continue  # no cargada o en otra dirección: no se compara
                remoto = w.leer(h, dir_, 16)
                if len(remoto) == 16 and remoto != original:
                    parche = analisis.describir_parche(remoto)
                    nuevo("defensa-parcheada", f"{fn} modificado en memoria: {desc} desactivado", "alta",
                          f"Los primeros bytes de {dll}!{fn} no son los del sistema ({parche}). Es el truco para que el antivirus "
                          "no vea los scripts o el registro de eventos. Algunos productos de seguridad legítimos también los "
                          "modifican: compara con otros procesos.", "T1562.001", None,
                          f"en memoria: {remoto.hex(' ')}  |  original: {original.hex(' ')}", dir_=dir_)

        # 6. Revisión a fondo: firmas YARA en toda la memoria privada legible.
        if profundo and yara is not None and yara.activo:
            ya = set(marcadas)
            for r in regiones:
                if cancelar is not None and cancelar():
                    break
                if r.tipo != w.MEM_PRIVATE or not w.legible(r.proteccion) or r.base_asignacion in ya:
                    continue
                if r.tamano > _MAX_REGION_PROFUNDO:
                    continue
                datos = w.leer(h, r.base, r.tamano)
                res.bytes_revisados += len(datos)
                for regla, desc, grav in yara.buscar(datos):
                    detalle = f"La regla «{regla}» ({desc}) coincide con esta memoria."
                    if not r.ejecutable:
                        grav = bajar(grav, 2 if jit else 1)
                        detalle += (" Está en memoria de datos, no de código: puede ser solo texto (por ejemplo, una página web "
                                    "o un documento que menciona la herramienta).")
                    nuevo("firma-en-memoria", f"Firma de {regla} en memoria", grav, detalle, "", r,
                          analisis.vista_previa(datos[:4096]))
    finally:
        w.cerrar(h)


# En la revisión a fondo no se leen regiones más grandes que esto (montículos
# enormes de navegadores o bases de datos): el escaneo se haría eterno.
_MAX_REGION_PROFUNDO = 32 << 20


def _volcar(h, pid: int, r: w.Region, carpeta: Path, max_bytes: int, datos: bytes = b"") -> str:
    carpeta.mkdir(parents=True, exist_ok=True)
    datos = datos or w.leer(h, r.base, min(r.tamano, max_bytes))
    if not datos:
        return ""
    destino = carpeta / f"pid{pid}-0x{r.base:x}.bin"
    destino.write_bytes(datos)
    return str(destino)


def sin_acceso_inesperado(res: Resultado) -> list[tuple[int, str]]:
    return [(pid, n) for pid, n in res.procesos_sin_acceso if n.lower() not in _ESPERADOS_SIN_ACCESO]
