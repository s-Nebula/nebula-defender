"""Tipos comunes: un hallazgo en memoria y el resultado de un escaneo."""

from __future__ import annotations

import dataclasses
import datetime as _dt
import platform
import socket
from dataclasses import dataclass, field

GRAVEDADES = ("crítica", "alta", "media", "baja", "info")
_ORDEN = {g: i for i, g in enumerate(GRAVEDADES)}


@dataclass
class Hallazgo:
    """Algo sospechoso en la memoria de un proceso."""

    tipo: str  # identificador estable, p. ej. «memoria-privada-ejecutable»
    titulo: str
    gravedad: str
    pid: int
    proceso: str
    detalle: str
    mitre: str = ""
    direccion: int | None = None
    tamano: int | None = None
    proteccion: str = ""
    ruta: str = ""
    evidencia: str = ""  # vista previa en hexadecimal, cadenas o regla YARA
    volcado: str = ""  # archivo con la región copiada, si se pidió

    def __post_init__(self) -> None:
        if self.gravedad not in _ORDEN:
            raise ValueError(f"gravedad desconocida: {self.gravedad}")

    @property
    def orden(self) -> int:
        return _ORDEN[self.gravedad]

    def a_dict(self) -> dict:
        d = dataclasses.asdict(self)
        if self.direccion is not None:
            d["direccion"] = f"0x{self.direccion:x}"
        return d


@dataclass
class Resultado:
    hallazgos: list[Hallazgo] = field(default_factory=list)
    procesos_revisados: int = 0
    procesos_sin_acceso: list[tuple[int, str]] = field(default_factory=list)
    regiones_revisadas: int = 0
    yara: bool = False
    profundo: bool = False
    cancelado: bool = False
    bytes_revisados: int = 0
    inicio: str = field(default_factory=lambda: _ahora())
    fin: str = ""

    def agregar(self, h: Hallazgo) -> None:
        self.hallazgos.append(h)

    def ordenados(self) -> list[Hallazgo]:
        return sorted(self.hallazgos, key=lambda h: (h.orden, h.pid, h.direccion or 0))

    def conteo(self) -> dict[str, int]:
        c = {g: 0 for g in GRAVEDADES}
        for h in self.hallazgos:
            c[h.gravedad] += 1
        return c

    def a_dict(self, version: str) -> dict:
        return {
            "herramienta": "nebula-defender",
            "version": version,
            "equipo": socket.gethostname(),
            "sistema": f"{platform.system()} {platform.release()}",
            "inicio": self.inicio,
            "fin": self.fin,
            "procesos_revisados": self.procesos_revisados,
            "procesos_sin_acceso": [{"pid": p, "proceso": n} for p, n in self.procesos_sin_acceso],
            "regiones_revisadas": self.regiones_revisadas,
            "yara": self.yara,
            "profundo": self.profundo,
            "cancelado": self.cancelado,
            "bytes_revisados": self.bytes_revisados,
            "conteo": self.conteo(),
            "hallazgos": [h.a_dict() for h in self.ordenados()],
        }


def _ahora() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def subir(gravedad: str, pasos: int = 1) -> str:
    """Sube la gravedad `pasos` niveles, sin pasar de crítica."""
    return GRAVEDADES[max(0, _ORDEN[gravedad] - pasos)]


def bajar(gravedad: str, pasos: int = 1) -> str:
    return GRAVEDADES[min(len(GRAVEDADES) - 1, _ORDEN[gravedad] + pasos)]
