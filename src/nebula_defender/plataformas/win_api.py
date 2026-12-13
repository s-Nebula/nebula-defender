"""Llamadas a la API de Windows con ctypes (sin dependencias).

Todo es de solo lectura: se abren los procesos con permisos de consulta y
lectura de memoria, nunca de escritura ni de terminación.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
from dataclasses import dataclass

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
advapi = ctypes.WinDLL("advapi32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
THREAD_QUERY_INFORMATION = 0x0040
THREAD_QUERY_LIMITED_INFORMATION = 0x0800

MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000

PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100
EJECUTABLE = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
ESCRIBIBLE_EJEC = PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY

TH32CS_SNAPPROCESS = 0x2
TH32CS_SNAPTHREAD = 0x4
TH32CS_SNAPMODULE = 0x8
TH32CS_SNAPMODULE32 = 0x10
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_PROT = {
    0x01: "---", 0x02: "r--", 0x04: "rw-", 0x08: "rw-(cow)",
    0x10: "--x", 0x20: "r-x", 0x40: "rwx", 0x80: "rwx(cow)",
}


def legible(p: int) -> bool:
    """Se puede leer sin provocar fallos: no es NOACCESS ni GUARD."""
    return bool(p & 0xEE) and not (p & PAGE_GUARD) and not (p & 0x01)


def proteccion_texto(p: int) -> str:
    t = _PROT.get(p & 0xFF, f"0x{p:x}")
    if p & PAGE_GUARD:
        t += "+guard"
    return t


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ThreadID", wt.DWORD),
        ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", wt.DWORD),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD), ("th32ProcessID", wt.DWORD),
        ("GlblcntUsage", wt.DWORD), ("ProccntUsage", wt.DWORD), ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wt.DWORD), ("hModule", wt.HMODULE), ("szModule", wt.WCHAR * 256),
        ("szExePath", wt.WCHAR * 260),
    ]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ExitStatus", ctypes.c_long), ("PebBaseAddress", ctypes.c_void_p), ("AffinityMask", ctypes.c_size_t),
        ("BasePriority", ctypes.c_long), ("UniqueProcessId", ctypes.c_size_t),
        ("InheritedFromUniqueProcessId", ctypes.c_size_t),
    ]


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wt.DWORD), ("HighPart", ctypes.c_long)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wt.DWORD), ("Luid", LUID), ("Attributes", wt.DWORD)]


k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Module32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
k32.Module32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
k32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
k32.IsWow64Process.argtypes = [wt.HANDLE, ctypes.POINTER(wt.BOOL)]
k32.GetCurrentProcess.restype = wt.HANDLE
k32.GetModuleHandleW.restype = wt.HMODULE
k32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
k32.LoadLibraryW.restype = wt.HMODULE
k32.LoadLibraryW.argtypes = [wt.LPCWSTR]
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetProcAddress.argtypes = [wt.HMODULE, ctypes.c_char_p]
psapi.GetMappedFileNameW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.LPWSTR, wt.DWORD]
psapi.GetMappedFileNameW.restype = wt.DWORD
ntdll.NtQueryInformationProcess.argtypes = [wt.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long
ntdll.NtQueryInformationThread.argtypes = [wt.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
ntdll.NtQueryInformationThread.restype = ctypes.c_long
advapi.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
advapi.LookupPrivilegeValueW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.POINTER(LUID)]
advapi.AdjustTokenPrivileges.argtypes = [wt.HANDLE, wt.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES), wt.DWORD, ctypes.c_void_p, ctypes.c_void_p]


@dataclass
class Proceso:
    pid: int
    padre: int
    nombre: str


@dataclass
class Region:
    base: int
    base_asignacion: int
    tamano: int
    estado: int
    proteccion: int
    proteccion_inicial: int
    tipo: int

    @property
    def ejecutable(self) -> bool:
        return bool(self.proteccion & EJECUTABLE) and not (self.proteccion & PAGE_GUARD)

    @property
    def rwx(self) -> bool:
        return bool(self.proteccion & ESCRIBIBLE_EJEC)


def activar_sedebug() -> bool:
    """Pide SeDebugPrivilege para poder leer procesos de servicios (SYSTEM)."""
    token = wt.HANDLE()
    if not advapi.OpenProcessToken(k32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(token)):
        return False
    try:
        luid = LUID()
        if not advapi.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES(1, luid, 0x2)
        advapi.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        return ctypes.get_last_error() == 0
    finally:
        k32.CloseHandle(token)


def procesos() -> list[Proceso]:
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (None, INVALID_HANDLE_VALUE):
        return []
    out = []
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out.append(Proceso(e.th32ProcessID, e.th32ParentProcessID, e.szExeFile))
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out


def hilos() -> dict[int, list[int]]:
    """{pid: [tid, ...]} de todo el sistema en una sola foto."""
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snap in (None, INVALID_HANDLE_VALUE):
        return {}
    out: dict[int, list[int]] = {}
    try:
        e = THREADENTRY32()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Thread32First(snap, ctypes.byref(e))
        while ok:
            out.setdefault(e.th32OwnerProcessID, []).append(e.th32ThreadID)
            ok = k32.Thread32Next(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out


def modulos(pid: int) -> list[tuple[str, int, int, str]]:
    """[(nombre, base, tamaño, ruta)] de los módulos cargados."""
    for _ in range(3):  # ERROR_BAD_LENGTH / PARTIAL_COPY: se reintenta
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        if snap not in (None, INVALID_HANDLE_VALUE):
            break
    else:
        return []
    out = []
    try:
        e = MODULEENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Module32FirstW(snap, ctypes.byref(e))
        while ok:
            out.append((e.szModule, e.modBaseAddr or 0, e.modBaseSize, e.szExePath))
            ok = k32.Module32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out


def abrir(pid: int) -> int | None:
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    return h or None


def cerrar(h) -> None:
    if h:
        k32.CloseHandle(h)


def regiones(h) -> list[Region]:
    out = []
    mbi = MEMORY_BASIC_INFORMATION()
    direccion = 0
    while True:
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(direccion), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        base = mbi.BaseAddress or 0
        if mbi.State == MEM_COMMIT:
            out.append(Region(base, mbi.AllocationBase or 0, mbi.RegionSize, mbi.State, mbi.Protect, mbi.AllocationProtect, mbi.Type))
        siguiente = base + mbi.RegionSize
        if siguiente <= direccion or siguiente >= 0x7FFFFFFF0000:
            break
        direccion = siguiente
    return out


def region_de(h, direccion: int) -> Region | None:
    mbi = MEMORY_BASIC_INFORMATION()
    if not k32.VirtualQueryEx(h, ctypes.c_void_p(direccion), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        return None
    return Region(mbi.BaseAddress or 0, mbi.AllocationBase or 0, mbi.RegionSize, mbi.State, mbi.Protect, mbi.AllocationProtect, mbi.Type)


def leer(h, direccion: int, n: int) -> bytes:
    buf = ctypes.create_string_buffer(n)
    leidos = ctypes.c_size_t(0)
    k32.ReadProcessMemory(h, ctypes.c_void_p(direccion), buf, n, ctypes.byref(leidos))
    return buf.raw[: leidos.value]


def archivo_mapeado(h, direccion: int) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    n = psapi.GetMappedFileNameW(h, ctypes.c_void_p(direccion), buf, 1024)
    return buf.value if n else ""


def ruta_imagen(h, nativa: bool = False) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    n = wt.DWORD(1024)
    if k32.QueryFullProcessImageNameW(h, 1 if nativa else 0, buf, ctypes.byref(n)):
        return buf.value
    return ""


def es_wow64(h) -> bool:
    r = wt.BOOL(0)
    k32.IsWow64Process(h, ctypes.byref(r))
    return bool(r.value)


def base_imagen_peb(h) -> int | None:
    """ImageBaseAddress según el PEB (offset 0x10 en x64)."""
    pbi = PROCESS_BASIC_INFORMATION()
    if ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None) != 0 or not pbi.PebBaseAddress:
        return None
    datos = leer(h, pbi.PebBaseAddress + 0x10, 8)
    return int.from_bytes(datos, "little") if len(datos) == 8 else None


def inicio_hilo(tid: int) -> int | None:
    """Dirección de arranque del hilo (ThreadQuerySetWin32StartAddress = 9)."""
    ht = k32.OpenThread(THREAD_QUERY_INFORMATION, False, tid) or k32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
    if not ht:
        return None
    try:
        dir_ = ctypes.c_void_p()
        if ntdll.NtQueryInformationThread(ht, 9, ctypes.byref(dir_), ctypes.sizeof(dir_), None) != 0:
            return None
        return dir_.value
    finally:
        k32.CloseHandle(ht)


def funcion_local(dll: str, funcion: str) -> int | None:
    """Dirección de una función en NUESTRO proceso. Las DLL del sistema se
    cargan en la misma dirección en todos los procesos de una misma sesión
    de arranque, así que sirve para comparar con la copia del otro proceso."""
    mod = k32.GetModuleHandleW(dll) or k32.LoadLibraryW(dll)
    if not mod:
        return None
    return k32.GetProcAddress(mod, funcion.encode()) or None
