"""Reglas YARA opcionales. Si `yara-python` no está instalado, el escaneo
sigue sin ellas y lo avisa."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from .modelo import GRAVEDADES


class MotorYara:
    def __init__(self, carpetas: list[Path] | None = None) -> None:
        self.error = ""
        self.reglas = None
        self.archivos: list[Path] = []
        try:
            import yara  # type: ignore
        except ImportError:
            self.error = "yara-python no está instalado (pip install yara-python): se escanea sin reglas YARA"
            return
        fuentes: dict[str, str] = {}
        for p in self._archivos(carpetas):
            fuentes[p.stem] = p.read_text(encoding="utf-8")
            self.archivos.append(p)
        if not fuentes:
            self.error = "no hay reglas .yar"
            return
        try:
            self.reglas = yara.compile(sources=fuentes)
        except yara.Error as e:  # regla mal escrita
            self.error = f"reglas YARA con errores: {e}"

    @staticmethod
    def _archivos(carpetas: list[Path] | None) -> list[Path]:
        if carpetas:
            out: list[Path] = []
            for c in carpetas:
                out += sorted(c.glob("*.yar")) + sorted(c.glob("*.yara")) if c.is_dir() else [c]
            return out
        base = resources.files("nebula_defender") / "reglas"
        return sorted(Path(str(p)) for p in base.iterdir() if p.name.endswith(".yar"))

    @property
    def activo(self) -> bool:
        return self.reglas is not None

    def buscar(self, datos: bytes) -> list[tuple[str, str, str]]:
        """Devuelve [(regla, descripción, gravedad)] de las reglas que coinciden.
        La gravedad sale del campo meta «gravedad» de la regla (alta si no tiene)."""
        if not self.reglas or not datos:
            return []
        out = []
        for m in self.reglas.match(data=datos, timeout=10):
            desc = str(m.meta.get("descripcion") or m.meta.get("description") or "")
            grav = str(m.meta.get("gravedad") or "alta")
            out.append((m.rule, desc, grav if grav in GRAVEDADES else "alta"))
        return out
