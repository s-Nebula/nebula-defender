"""Simulador INOFENSIVO para comprobar que Nebula Defender detecta.

Hace, dentro de su propio proceso y sin tocar ningún otro, lo mismo que deja
en memoria un implante: una región RWX con una cabecera PE falsa y un hilo que
arranca en memoria privada. El «código» solo llama a Sleep: no hace nada.
Lleva el marcador NEBULA-DEFENDER-PRUEBA-INOFENSIVA para la regla YARA de
prueba. Es el equivalente en memoria del archivo EICAR.
"""

from __future__ import annotations

import os
import struct
import sys
import time

MARCADOR = b"NEBULA-DEFENDER-PRUEBA-INOFENSIVA"


def cabecera_pe_falsa(tamano: int = 0x1000) -> bytes:
    datos = bytearray(tamano)
    datos[0:2] = b"MZ"
    struct.pack_into("<I", datos, 0x3C, 0x80)
    datos[0x80:0x84] = b"PE\0\0"
    datos[0x200 : 0x200 + len(MARCADOR)] = MARCADOR
    return bytes(datos)


def cabecera_elf_falsa(tamano: int = 0x1000) -> bytes:
    datos = bytearray(tamano)
    datos[0:4] = b"\x7fELF"
    datos[0x200 : 0x200 + len(MARCADOR)] = MARCADOR
    return bytes(datos)


def _windows(segundos: int) -> None:
    import ctypes
    import ctypes.wintypes as wt

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
    k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    k32.CreateThread.restype = wt.HANDLE
    k32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p]
    k32.GetModuleHandleW.restype = wt.HMODULE
    k32.GetProcAddress.restype = ctypes.c_void_p
    k32.GetProcAddress.argtypes = [wt.HMODULE, ctypes.c_char_p]
    MEM = 0x3000  # MEM_COMMIT | MEM_RESERVE

    # 1. Región RWX con un «programa» falso (solo la cabecera y el marcador).
    falso = k32.VirtualAlloc(None, 0x10000, MEM, 0x40)
    ctypes.memmove(falso, cabecera_pe_falsa(), 0x1000)

    # 2. Trampolín r-x: «jmp [Sleep]». El hilo arranca aquí y se queda dormido.
    sleep = k32.GetProcAddress(k32.GetModuleHandleW("kernel32"), b"Sleep")
    codigo = b"\xff\x25\x00\x00\x00\x00" + struct.pack("<Q", sleep) + MARCADOR
    tramp = k32.VirtualAlloc(None, 0x1000, MEM, 0x04)
    ctypes.memmove(tramp, codigo, len(codigo))
    viejo = wt.DWORD()
    k32.VirtualProtect(tramp, 0x1000, 0x20, ctypes.byref(viejo))
    k32.CreateThread(None, 0, tramp, ctypes.c_void_p(0xFFFFFFFF), 0, None)

    print(f"Simulador activo. PID {os.getpid()}")
    print(f"  región RWX con cabecera PE falsa en 0x{falso:x}")
    print(f"  hilo dormido que arranca en memoria privada 0x{tramp:x}")
    print(f"Escanéalo con:  nebula-defender escanear --pid {os.getpid()}")
    sys.stdout.flush()
    time.sleep(segundos)


def _linux(segundos: int) -> None:
    import mmap

    region = mmap.mmap(-1, 0x10000, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    region.write(cabecera_elf_falsa())
    print(f"Simulador activo. PID {os.getpid()}")
    print("  región anónima rwx con cabecera ELF falsa")
    print(f"Escanéalo con:  nebula-defender escanear --pid {os.getpid()}")
    sys.stdout.flush()
    time.sleep(segundos)
    region.close()


def correr(segundos: int = 300) -> int:
    print("Nebula Defender · simulador inofensivo (no toca otros procesos ni el disco)")
    if os.name == "nt":
        _windows(segundos)
    else:
        _linux(segundos)
    print("Simulador terminado.")
    return 0
