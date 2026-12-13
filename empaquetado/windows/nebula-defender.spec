# PyInstaller: nebula-defender.exe (consola, en carpeta).
# Uso en Windows, con el paquete instalado (pip install .[yara]):
#   python -m PyInstaller --noconfirm --clean nebula-defender.spec
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs

datos = collect_data_files("nebula_defender", includes=["reglas/*.yar"])
binarios = collect_dynamic_libs("yara")

a = Analysis(
    ["lanzador.py"],
    datas=datos,
    binaries=binarios,
    hiddenimports=["yara", "nebula_defender.plataformas.windows", "nebula_defender.plataformas.win_api"],
    excludes=["tkinter", "unittest", "pydoc", "test"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="nebula-defender",
    icon="nebula-defender.ico",
    version="version_info.txt",
    console=True,
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="nebula-defender", upx=False)
