# PyInstaller recipe for RF4BiteAlarm.exe (one file, no console). Run: pyinstaller rf4.spec
from PyInstaller.utils.hooks import collect_submodules

datas = [(f, ".") for f in ("app.ico", "lakes.json", "maps.txt", "Fishing-bell-sound-effect.mp3",
                            "species_table.json", "learned_rods.json", "shield_tpl.png")]
hidden = collect_submodules("scapy.layers") + ["winsdk.windows.globalization", "win32com.propsys", "win32com.propsys.pscon", "pythoncom", "pywintypes",
                                               "win32gui", "win32con", "_build_info"]

a = Analysis(["rf4_bite_alarm.py"], pathex=["."], datas=datas, hiddenimports=hidden,
             excludes=["matplotlib", "IPython", "cryptography", "pygame"])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, name="RF4BiteAlarm", icon="app.ico",
          console=False, upx=False)
