# PyInstaller: dos ejecutables en la misma carpeta «NebulaDefender»
#   NebulaDefender.exe    ventana para usuarios (pide administrador al abrir)
#   nebula-defender.exe   línea de comandos (también lanza el simulador de prueba)
# Uso en Windows, con el paquete instalado (pip install .[yara,gui] pyinstaller):
#   python -m PyInstaller --noconfirm --clean nebula-defender.spec
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs

datos = collect_data_files("nebula_defender", includes=["reglas/*.yar", "gui/ui/*"]) + collect_data_files("webview")
binarios = collect_dynamic_libs("yara") + collect_dynamic_libs("webview")
ocultos = ["yara", "nebula_defender.plataformas.windows", "nebula_defender.plataformas.win_api"]
fuera = ["tkinter", "unittest", "pydoc", "test"]

gui = Analysis(["lanzador_gui.py"], datas=datos, binaries=binarios,
               hiddenimports=ocultos + ["webview", "clr", "nebula_defender.gui.app"], excludes=fuera)
cli = Analysis(["lanzador.py"], datas=datos, binaries=collect_dynamic_libs("yara"), hiddenimports=ocultos, excludes=fuera)

exe_gui = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True, name="NebulaDefender",
              icon="nebula-defender.ico", version="version_info.txt", console=False, uac_admin=True, upx=False)
exe_cli = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True, name="nebula-defender",
              icon="nebula-defender.ico", version="version_info.txt", console=True, upx=False)

coll = COLLECT(exe_gui, gui.binaries, gui.datas, exe_cli, cli.binaries, cli.datas, name="NebulaDefender", upx=False)
