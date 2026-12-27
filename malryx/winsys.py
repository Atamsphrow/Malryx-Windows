"""Analyse du système Windows local : dossiers à risque, démarrage automatique, processus, clés USB."""
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

from .paths import Stopped

IS_WIN = sys.platform == "win32"

try:
    import psutil  # pip install psutil
except ImportError:
    psutil = None


def console_encoding():
    """Code page des programmes en ligne de commande Windows (OEM : cp850 sur un Windows français)."""
    if IS_WIN:
        try:
            import ctypes
            return f"cp{ctypes.windll.kernel32.GetOEMCP()}"
        except Exception:
            return "cp850"
    return "utf-8"


def run_text(cmd, timeout=60, encoding=None):
    """Exécute une commande système et renvoie sa sortie texte SANS JAMAIS lever d'exception d'encodage :
    les caractères inattendus (accents d'un Windows localisé…) sont remplacés au lieu de faire planter."""
    import subprocess
    try:
        r = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
                           creationflags=0x08000000 if IS_WIN else 0)
    except (OSError, subprocess.SubprocessError):
        return -1, ""
    enc = encoding or console_encoding()
    out = (r.stdout or b"") + (r.stderr or b"")
    return r.returncode, out.decode(enc, errors="replace")


# dossiers personnels → leur nom dans le registre
USER_DIRS = {"Desktop": "Desktop", "Documents": "Personal", "Downloads": "{374DE290-123F-4565-9164-39C4925E467B}",
             "Pictures": "My Pictures", "Videos": "My Video", "Music": "My Music"}
_SHELL_FOLDERS = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"


def user_dirs(names=("Desktop", "Documents", "Downloads", "Pictures"), home=None, root=None, prefix=""):
    """Vrais emplacements du Bureau, de Documents… : OneDrive (ou l'utilisateur) les déplace souvent, et le dossier
    C:\\Users\\X\\Documents d'origine n'est alors plus celui qui est utilisé. L'emplacement d'origine est gardé s'il existe encore.
    home, root, prefix : pour un autre compte Windows (désinstallation)."""
    base, out = Path(home or Path.home()), []
    for n in names:
        places = [base / n]
        if IS_WIN:
            import winreg
            try:
                with winreg.OpenKey(root or winreg.HKEY_CURRENT_USER, prefix + _SHELL_FOLDERS) as k:
                    v = str(winreg.QueryValueEx(k, USER_DIRS[n])[0])
                v = os.path.expandvars(re.sub("%userprofile%", lambda m: str(base), v, flags=re.I))
                if re.match(r"[A-Za-z]:\\|\\\\", v):
                    places.insert(0, Path(v))
            except OSError:
                pass
        out += [p for p in places if p.is_dir()]
    return unique_dirs(out)


def unique_dirs(dirs):
    """Sans répétition, même si un dossier est écrit de deux façons (nom court C:\\Users\\HLNE~1, lien, majuscules)."""
    seen = {}
    for d in dirs:
        seen.setdefault(real(d), d)
    return list(seen.values())


def real(path):
    try:
        return os.path.normcase(os.path.realpath(path))
    except (OSError, ValueError):
        return os.path.normcase(os.path.abspath(path))


_attr_api = None


def _change_time(path):
    """Date du dernier changement réel d'un fichier (ChangeTime) ; 0 si le disque ne la connaît pas (clé USB en FAT)."""
    global _attr_api
    import ctypes
    from ctypes import wintypes
    if _attr_api is None:
        class Basic(ctypes.Structure):
            _fields_ = [(n, ctypes.c_longlong) for n in ("created", "accessed", "written", "changed")] + [("attributes", wintypes.DWORD)]
        k = ctypes.WinDLL("kernel32")
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.HANDLE]
        k.CreateFileW.restype = wintypes.HANDLE
        k.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        _attr_api = k, Basic
    k, Basic = _attr_api
    h = k.CreateFileW(str(path), 0x80, 7, None, 3, 0x02000000, None)       # lecture des attributs seulement : jamais refusée car « ouvert »
    if h in (None, wintypes.HANDLE(-1).value):
        return 0
    try:
        b = Basic()
        return b.changed if k.GetFileInformationByHandleEx(h, 0, ctypes.byref(b), ctypes.sizeof(b)) else 0
    finally:
        k.CloseHandle(h)


def stamp(path):
    """Identité d'un fichier à un instant donné : (taille, date, dernier changement réel, création, numéro sur le disque).
    Un programme peut remettre l'ancienne date d'un fichier qu'il vient de modifier ; Windows note à part le moment du vrai
    changement, que os.stat ne montre pas.

    L'horloge de Windows avance par pas de 16 ms : deux changements plus rapprochés portent la même date. Un fichier changé à
    l'instant reçoit donc une identité unique, jamais reconnue ensuite : il sera relu."""
    st = os.stat(path)
    changed = _change_time(path) if IS_WIN else st.st_ctime_ns
    if changed and abs(time.time_ns() - ((changed - 116444736000000000) * 100 if IS_WIN else changed)) < 50_000_000:
        changed = int.from_bytes(os.urandom(8))
    return st.st_size, st.st_mtime_ns, changed, getattr(st, "st_birthtime_ns", None) or st.st_ctime_ns, st.st_ino


def walk(roots, cancel=None):
    """Comme os.walk, avec plusieurs départs et les éléments de os.scandir : (dossier, [sous-dossiers], [fichiers]).

    • chaque dossier n'est vu qu'une fois, même si un départ en contient un autre ;
    • sous Windows, la taille et les dates d'un fichier (element.stat()) sont connues sans le rouvrir ;
    • une jonction est suivie seulement si sa cible n'est pas déjà parcourue : pas de boucle sans fin.
    Comme avec os.walk, retirer un élément de la liste des sous-dossiers évite d'y entrer."""
    roots = unique_dirs(roots)
    starts = {os.path.normcase(os.path.abspath(r)) for r in roots} | {real(r) for r in roots}
    covered = [real(r) for r in roots]
    stack = [os.fspath(r) for r in reversed(roots)]
    while stack:
        here = stack.pop()
        if cancel and cancel():
            return
        dirs, files = [], []
        try:
            with os.scandir(here) as it:
                for e in it:
                    try:
                        (dirs if e.is_dir() else files).append(e)
                    except OSError:
                        files.append(e)
        except OSError:                 # accès refusé, clé USB retirée… : on garde ce qui a été lu
            pass
        yield here, dirs, files
        for e in reversed(dirs):
            if e.is_symlink() or os.path.normcase(e.path) in starts:
                continue
            if e.is_junction():
                target, own = real(e.path), os.path.normcase(os.path.abspath(e.path))
                if target != own:       # (égal : disque monté dans un dossier, à parcourir normalement)
                    if any((target + os.sep).startswith(c.rstrip(os.sep) + os.sep) for c in covered) \
                            or (own + os.sep).startswith(target.rstrip(os.sep) + os.sep):
                        continue
                    covered.append(target)
            stack.append(e.path)


def risky_dirs():
    """Les endroits où les malwares se cachent le plus souvent."""
    env = os.environ.get
    dirs = user_dirs()
    if IS_WIN:
        dirs += [
            Path(env("TEMP", "")), Path(env("APPDATA", "")), Path(env("LOCALAPPDATA", "")) / "Temp",
            Path(env("PROGRAMDATA", "C:/ProgramData")),
            Path(env("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            Path(env("PROGRAMDATA", "C:/ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\StartUp",
            Path(env("PUBLIC", "C:/Users/Public")),
        ]
    else:
        dirs += [Path(tempfile.gettempdir()), Path.home() / ".config/autostart"]
    return unique_dirs(d for d in dirs if str(d) not in ("", ".") and d.exists())


def cloud_only(st):
    """Fichier OneDrive (ou autre) « en ligne uniquement » : le lire obligerait Windows à le télécharger."""
    return bool(getattr(st, "st_file_attributes", 0) & (0x1000 | 0x40000 | 0x400000))    # OFFLINE, RECALL_ON_OPEN / _DATA_ACCESS


REMOVABLE, FIXED, NETWORK, CDROM, RAMDISK = 2, 3, 4, 5, 6       # valeurs de GetDriveType


def drives(kinds=(REMOVABLE, FIXED, CDROM, RAMDISK)):
    """{racine : type} des lecteurs présents. Une image ISO ouverte apparaît comme un CD : c'est un moyen courant de
    livrer un malware, elle compte. Les lecteurs réseau sont exclus d'office : des heures d'analyse, chez quelqu'un d'autre."""
    if not IS_WIN:
        return {}
    import ctypes
    k, out = ctypes.windll.kernel32, {}
    mask = k.GetLogicalDrives()
    for i in range(26):
        root = f"{chr(65 + i)}:\\"
        if mask & (1 << i):
            kind = k.GetDriveTypeW(root)
            if kind in kinds and (kind == FIXED or os.path.exists(root)):       # lecteur vide : absent
                out[Path(root)] = kind
    return out


def adb_plugged():
    """Un téléphone avec le débogage USB actif est-il branché ? None : impossible à savoir. Sans lancer adb : Windows connaît
    déjà les interfaces de chaque appareil USB présent (classe FF, sous-classe 42, protocole 01 : c'est celle d'adb)."""
    if not IS_WIN:
        return None
    import ctypes
    import winreg
    size, present_usb = ctypes.c_ulong(), 0x100 | 0x1       # CM_GETIDLIST_FILTER_PRESENT | _ENUMERATOR
    try:
        cfg = ctypes.windll.cfgmgr32
        if cfg.CM_Get_Device_ID_List_SizeW(ctypes.byref(size), "USB", present_usb):
            return None
        buf = ctypes.create_unicode_buffer(size.value + 1)
        if cfg.CM_Get_Device_ID_ListW("USB", buf, size, present_usb):
            return None
    except (OSError, AttributeError):
        return None
    for dev in filter(None, buf[:].split("\0")):
        ids = reg_values(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Enum\{dev}").get("CompatibleIDs", ((), 0))[0]
        if any("class_ff&subclass_42&prot_01" in str(i).lower() for i in ids or ()):
            return True
    return False


def full_scan_dirs():
    return list(drives()) if IS_WIN else [Path("/")]


# interpréteurs de Windows : au démarrage, ce qui compte est le fichier qu'ils exécutent
_HOSTS = {"rundll32", "regsvr32", "wscript", "cscript", "mshta", "cmd", "powershell", "pwsh", "msiexec", "java", "javaw",
          "python", "pythonw", "conhost", "forfiles"}
_CODE = r"\.(?:exe|com|scr|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|dll|ocx|cpl|msi|jar|py|pyw|pif)"


def _exe_from_command(cmd):
    """Fichier réellement lancé par une commande de démarrage, y compris C:\\Program Files\\X\\x.exe -tray sans guillemets,
    rundll32 …\\x.dll,Start ou wscript …\\x.vbs."""
    cmd = os.path.expandvars(str(cmd).strip()[:8192])       # au-delà, Windows ne lancerait rien : c'est une valeur piégée
    quoted = re.match(r'"([^"]+)"?\s*(.*)', cmd, re.S)
    if quoted:
        prog, rest = quoted.groups()
    else:               # comme Windows : le premier découpage aux espaces qui désigne un vrai fichier (« .exe » sous-entendu)
        prog = rest = ""
        for m in list(re.finditer(r"\s+|$", cmd))[:20]:
            prog = next((c for c in (cmd[:m.start()], cmd[:m.start()] + ".exe") if os.path.isfile(c)), "")
            if prog:
                rest = cmd[m.end():]
                break
        if not prog and cmd:
            word = re.match(r"\S+", cmd)
            m = re.search(_CODE + r'(?=[\s,"]|$)', cmd, re.I) if re.search(r"[\\/]", word.group()) else word
            prog, rest = cmd[:(m or word).end()], cmd[(m or word).end():]
    if not prog:
        return None
    if not re.search(r"[\\/]", prog):
        prog = shutil.which(prog) or prog
    if re.split(r"[\\/]", prog)[-1].lower().removesuffix(".exe") in _HOSTS:
        for m in re.finditer(r'"([^"]+?' + _CODE + r')"|([A-Za-z]:\\[^"<>|]{0,500}?' + _CODE + r')(?=[\s,"]|$)', rest, re.I):
            target = m.group(1) or m.group(2)
            if os.path.isfile(target):
                return target
    return prog


_CV = r"Software\Microsoft\Windows\CurrentVersion"
_RUN = _CV + r"\Run"
_APPROVED = _CV + r"\Explorer\StartupApproved"
_BACKUP = r"Software\Malryx\DisabledAutoruns"
# (ruche, clé, sous-clé où Malryx range les éléments désactivés, sous-clé où Windows note ceux du Gestionnaire des tâches)
RUN_KEYS = [
    ("HKCU", _RUN, "", "Run"),
    ("HKCU", _CV + r"\RunOnce", "RunOnce", None),
    ("HKCU", _CV + r"\Policies\Explorer\Run", "Policies", None),
    ("HKLM", _RUN, "", "Run"),
    ("HKLM", _CV + r"\RunOnce", "RunOnce", None),
    ("HKLM", _CV + r"\Policies\Explorer\Run", "Policies", None),
    ("HKLM", _RUN.replace("Software", r"Software\WOW6432Node", 1), "Run32", "Run32"),
]


def _hive(name):
    import winreg
    return winreg.HKEY_CURRENT_USER if name == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def reg_values(root, key):
    """{nom : (donnée, type)} d'une clé du registre ; vide si elle n'existe pas ou n'est pas lisible."""
    import winreg
    out = {}
    try:
        with winreg.OpenKey(root, key) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                n, v, t = winreg.EnumValue(k, i)
                out[n] = (v, t)
    except OSError:
        pass
    return out


def _off_in_windows(hive, sub):
    """Éléments désactivés dans le Gestionnaire des tâches (premier octet impair)."""
    if not sub:
        return set()
    return {n for n, (v, _) in reg_values(_hive(hive), _APPROVED + "\\" + sub).items() if isinstance(v, bytes) and v[:1] and v[0] & 1}


def autoruns():
    """Programmes lancés au démarrage (clés Run, RunOnce et stratégies du registre)."""
    items = []
    if not IS_WIN:
        return items
    for hive, key, store, approved in RUN_KEYS:
        off = _off_in_windows(hive, approved)
        for name, (value, kind) in reg_values(_hive(hive), key).items():
            if isinstance(value, str) and value.strip():
                items.append({"key": key, "hive": hive, "store": store, "approved": approved, "name": name, "command": value,
                              "type": kind, "exe": _exe_from_command(value), "disabled": name in off})
    return items


def running_executables():
    exes = {}
    if psutil is None:
        return exes
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            if p.info["exe"]:
                exes.setdefault(p.info["exe"], []).append(p.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return exes


def kill_process(exe_path):
    if psutil is None:
        return 0
    killed = []
    for p in psutil.process_iter(["exe"]):
        try:
            if p.info["exe"] and os.path.normcase(p.info["exe"]) == os.path.normcase(exe_path):
                p.kill(); killed.append(p)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    wait_exit(killed)
    return len(killed)


def wait_exit(procs, timeout=5):
    """Attend la fin réelle des processus tués : tant qu'un programme n'est pas terminé, Windows verrouille son
    .exe et la mise en quarantaine échoue (« [WinError 5] Accès refusé »)."""
    try:
        psutil.wait_procs(procs, timeout=timeout)
    except (psutil.Error, OSError):
        pass


def removable_drives():
    """Clés USB et cartes mémoire (Windows)."""
    return list(drives((REMOVABLE,)))


def set_autostart(enable, exe_path, args="--minimized"):
    """Démarrage automatique avec Windows (clé HKCU\\...\\Run, sans droits administrateur)."""
    if not IS_WIN:
        return False
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _RUN) as k:
        if enable:
            winreg.SetValueEx(k, "Malryx", 0, winreg.REG_SZ, f'"{exe_path}" {args}')
        else:
            try:
                winreg.DeleteValue(k, "Malryx")
            except FileNotFoundError:
                pass
    try:            # désactivé auparavant dans le Gestionnaire des tâches : Windows garderait ce choix
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _APPROVED + r"\Run", 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, "Malryx")
    except OSError:
        pass
    return True


def autostart_command():
    """Commande qui lance vraiment Malryx avec Windows, ou None : l'installateur et le Gestionnaire des tâches la changent aussi."""
    return next((i["command"] for i in autoruns() if i["name"] == "Malryx" and i["hive"] == "HKCU" and not i["disabled"]), None)


def explorer_command():
    """Commande du clic droit « Analyser avec Malryx », ou None."""
    return reg_values(_hive("HKCU"), r"Software\Classes\*\shell\Malryx\command").get("", (None, 0))[0] if IS_WIN else None


def user_busy():
    """Jeu, film ou présentation en plein écran : ce n'est pas le moment de déranger."""
    if not IS_WIN:
        return False
    import ctypes
    state = ctypes.c_int()
    try:
        return ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state)) == 0 and state.value in (2, 3, 4)
    except (OSError, AttributeError):
        return False


def is_admin():
    if not IS_WIN:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(exe, args=""):
    """Faux si l'utilisateur refuse la demande de Windows ou si le programme n'a pas pu démarrer."""
    if not IS_WIN:
        return False
    import ctypes
    run = ctypes.windll.shell32.ShellExecuteW
    run.restype = ctypes.c_ssize_t
    return run(None, "runas", exe, args, None, 1) > 32


def defender_status():
    """État de Windows Defender (informatif)."""
    if not IS_WIN:
        return None
    try:
        _, out = run_text(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                           "(Get-MpComputerStatus).RealTimeProtectionEnabled"], timeout=15)
        return {"True": True, "False": False}.get(out.strip().splitlines()[-1] if out.strip() else "")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Éléments de démarrage : registre, dossiers Startup, tâches planifiées
# ---------------------------------------------------------------------------
_PS = ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
_ASKING = set()         # demandes à PowerShell en cours


def _powershell(script, timeout):
    """Ce que PowerShell répond (octets). Une demande peut durer une minute : stop_asking() l'interrompt."""
    import subprocess
    with subprocess.Popen([*_PS, script], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as p:
        _ASKING.add(p)
        try:
            out = p.communicate(timeout=timeout)[0]
        finally:
            stopped = p not in _ASKING
            _ASKING.discard(p)
            p.kill()
    if stopped:
        raise Stopped           # et non « rien trouvé »
    return out


def stop_asking():
    """Malryx se ferme : il n'attend plus les réponses de PowerShell."""
    for p in list(_ASKING):
        _ASKING.discard(p)
        p.kill()


def _ps_json(script, timeout=40):
    """Exécute PowerShell et renvoie le JSON produit (liste)."""
    if not IS_WIN:
        return []
    import json
    try:
        out = _powershell(f"[Console]::OutputEncoding=[Text.Encoding]::UTF8; {script} | ConvertTo-Json -Depth 3 -Compress",
                          timeout).decode("utf-8", errors="ignore").strip()
        if not out:
            return []
        data = json.loads(out)
        return data if isinstance(data, list) else [data]
    except Exception:
        return []


def startup_folder(common=False):
    base = os.environ.get("PROGRAMDATA", "C:/ProgramData") if common else os.environ.get("APPDATA", "")
    return Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / ("StartUp" if common else "Startup")


def startup_folder_items():
    items = []
    for scope, common in (("Utilisateur", False), ("Tous", True)):
        d = startup_folder(common)
        if not IS_WIN or not d.is_dir():
            continue
        off = _off_in_windows("HKLM" if common else "HKCU", "StartupFolder")
        for f in d.iterdir():
            if f.is_file() and f.name.lower() != "desktop.ini":
                items.append({"source": f"Dossier Démarrage ({scope})", "name": f.stem, "command": str(f), "exe": str(f),
                              "kind": "folder", "hive": "HKLM" if common else "HKCU", "approved": "StartupFolder",
                              "disabled": f.name in off})
    return items


def scheduled_tasks():
    """Tâches planifiées non-Microsoft (endroit favori des malwares pour la persistance)."""
    rows = _ps_json("Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\\Microsoft\\*'} | "
                    "Select-Object TaskName,TaskPath,State,@{n='Exe';e={($_.Actions | Select-Object -First 1).Execute}},"
                    "@{n='Args';e={($_.Actions | Select-Object -First 1).Arguments}}")
    out = []
    for r in rows:
        exe = os.path.expandvars((r.get("Exe") or "").strip().strip('"'))
        out.append({"source": "Tâche planifiée", "name": r.get("TaskName"), "path": r.get("TaskPath"),
                    "command": f"{exe} {r.get('Args') or ''}".strip(),
                    "exe": _exe_from_command(f'"{exe}" {r.get("Args") or ""}') if exe else None,
                    "disabled": str(r.get("State")) in ("1", "Disabled"), "kind": "task"})
    return out


def all_startup_items(include_tasks=True):
    items = []
    for a in autoruns():
        a.update({"source": "Registre " + a["hive"], "kind": "registry"})
        items.append(a)
    items += startup_folder_items()
    items += disabled_autoruns()
    if include_tasks:
        items += scheduled_tasks()
    return items


def disabled_dir(common=False):
    d = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Malryx" / "demarrage_desactive"
    return d / "tous" if common else d


def disabled_autoruns():
    """Éléments désactivés par Malryx : ils ne sont plus dans Windows, mais chez lui."""
    if not IS_WIN:
        return []
    out = []
    for hive, key, store, _ in RUN_KEYS:
        for name, (value, kind) in reg_values(_hive("HKCU"), f"{_BACKUP}\\{hive}\\{store}".rstrip("\\")).items():
            out.append({"source": f"Registre {hive}", "name": name, "command": str(value), "hive": hive, "key": key, "store": store,
                        "type": kind, "exe": _exe_from_command(value), "kind": "registry", "disabled": True, "moved": True})
    for common in (False, True):
        d = disabled_dir(common)
        for f in d.iterdir() if d.is_dir() else ():
            if f.is_file():
                out.append({"source": f"Dossier Démarrage ({'Tous' if common else 'Utilisateur'})", "name": f.stem, "command": str(f),
                            "exe": str(f), "kind": "folder", "disabled": True, "moved": True, "hive": "HKLM" if common else "HKCU"})
    return out


def set_startup_item(item, enable):
    """Active / désactive un élément de démarrage (réversible : il revient exactement où il était)."""
    if not IS_WIN:
        return False
    import winreg
    if enable and item.get("approved") and not item.get("moved"):      # désactivé dans le Gestionnaire des tâches
        name = Path(item["command"]).name if item["kind"] == "folder" else item["name"]
        with winreg.OpenKey(_hive(item["hive"]), _APPROVED + "\\" + item["approved"], 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        return True
    if item["kind"] == "registry":
        hive, kind = _hive(item.get("hive", "HKCU")), item.get("type", winreg.REG_SZ)
        bk = f"{_BACKUP}\\{item.get('hive', 'HKCU')}\\{item.get('store') or ''}".rstrip("\\")
        if enable:
            with winreg.CreateKeyEx(hive, item.get("key", _RUN), 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, item["name"], 0, kind, item["command"])
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, bk, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, item["name"])
        else:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, bk) as k:
                winreg.SetValueEx(k, item["name"], 0, kind, item["command"])
            try:
                with winreg.OpenKey(hive, item.get("key", _RUN), 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, item["name"])
            except OSError:         # refusé : sans cela l'élément apparaîtrait en double (activé ET désactivé)
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, bk, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, item["name"])
                raise
        return True
    if item["kind"] == "folder":
        src, common = Path(item["command"]), item.get("hive") == "HKLM"
        folder = startup_folder(common) if enable else disabled_dir(common)
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / src.name
        if dest.exists():
            raise FileExistsError(f"« {src.name} » existe déjà dans {folder}")
        try:
            shutil.move(str(src), str(dest))
        except OSError:             # copié mais original non supprimable : on retire la copie
            if src.exists() and dest.exists():
                dest.unlink()
            raise
        return True
    if item["kind"] == "task":
        flag = "/ENABLE" if enable else "/DISABLE"
        tn = (item.get("path") or "\\") + item["name"]
        code, out = run_text(["schtasks", "/Change", "/TN", tn, flag])
        if code != 0:
            raise PermissionError(out.strip() or "refusé par Windows")
        return True
    return False


def blocked_file():
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Malryx" / "demarrage_bloque.json"


def mark_blocked(item):
    """Retient qu'un élément a été retiré du démarrage parce qu'il est MALVEILLANT (et non par choix de l'utilisateur) :
    la désinstallation rend à Windows les éléments désactivés par l'utilisateur, jamais ceux-là."""
    import json
    f = blocked_file()
    try:
        names = json.loads(f.read_text(encoding="utf-8")) if f.exists() else []
    except (OSError, ValueError):
        names = []
    try:
        f.write_text(json.dumps(sorted({*map(str, names), Path(item["command"]).name if item["kind"] == "folder" else item["name"]}),
                                ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def startup_snapshot():
    """État du démarrage : détecte les éléments ajoutés, mais aussi ceux dont la commande ou le fichier a été remplacé."""
    snap = {}
    for i in autoruns():
        i.update({"source": "Registre " + i["hive"], "kind": "registry"})
        snap["|".join((i["hive"], i["key"], i["name"], i["command"]))] = i
    for i in startup_folder_items():
        try:
            st = os.stat(i["command"])
            snap[f"{i['command']}|{st.st_size}|{st.st_mtime_ns}"] = i
        except OSError:
            continue
    return snap


# ---------------------------------------------------------------------------
# Registre : détournements classiques (Winlogon, IFEO, AppInit_DLLs)
# ---------------------------------------------------------------------------
REG_CHECKS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "explorer.exe"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit",
     os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "system32\\userinit.exe,")),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", ""),
    ("HKCU", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", None),
]
IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
SENSITIVE_IFEO = {"taskmgr.exe", "regedit.exe", "msconfig.exe", "cmd.exe", "explorer.exe", "msmpeng.exe",
                  "mbam.exe", "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "procexp.exe"}


def registry_findings():
    """Renvoie la liste des modifications suspectes du registre."""
    if not IS_WIN:
        return []
    import winreg
    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    found = []
    for hive, key, value, expected in REG_CHECKS:
        try:
            with winreg.OpenKey(hives[hive], key) as k:
                v, _ = winreg.QueryValueEx(k, value)
        except OSError:
            continue
        v = str(v).strip()
        plain = os.path.expandvars(v).lower().rstrip(", ")
        if plain in ("explorer.exe", "userinit.exe"):       # valeur normale, écrite autrement
            continue
        if expected is None:  # la valeur ne devrait pas exister
            found.append({"hive": hive, "key": key, "value": value, "data": v, "fix": "delete",
                          "reason": f"{value} redéfini pour l'utilisateur ({v})"})
        elif v and plain != expected.lower().rstrip(","):
            found.append({"hive": hive, "key": key, "value": value, "data": v, "fix": expected,
                          "reason": f"{value} modifié : « {v} » au lieu de « {expected or '(vide)'} »"})
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, IFEO) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, sub) as sk:
                        dbg, _ = winreg.QueryValueEx(sk, "Debugger")
                        sev = "élevé" if sub.lower() in SENSITIVE_IFEO else "moyen"
                        found.append({"hive": "HKLM", "key": IFEO + "\\" + sub, "value": "Debugger", "data": dbg,
                                      "fix": "delete", "severity": sev,
                                      "reason": f"Détournement IFEO de {sub} vers « {dbg} »"})
                except OSError:
                    continue
    except OSError:
        pass
    return found


def registry_path(f):
    """Emplacement affiché, et identifiant de l'élément dans la liste autorisée."""
    return f"{f['hive']}\\{f['key']}\\{f['value']}"


def fix_registry(f):
    import winreg
    hive = winreg.HKEY_LOCAL_MACHINE if f["hive"] == "HKLM" else winreg.HKEY_CURRENT_USER
    with winreg.OpenKey(hive, f["key"], 0, winreg.KEY_SET_VALUE) as k:
        if f["fix"] == "delete":
            winreg.DeleteValue(k, f["value"])
        else:
            winreg.SetValueEx(k, f["value"], 0, winreg.REG_SZ, f["fix"])
    return True


# ---------------------------------------------------------------------------
# Processus
# ---------------------------------------------------------------------------
def process_list():
    out = []
    if psutil is None:
        return out
    for p in psutil.process_iter(["pid", "name", "exe", "username", "memory_info", "create_time"]):
        mem = p.info["memory_info"].rss / 1e6 if p.info["memory_info"] else 0
        out.append({"pid": p.info["pid"], "name": p.info["name"] or "?", "exe": p.info["exe"] or "", "mem": mem,
                    "user": (p.info["username"] or "").split("\\")[-1], "born": p.info["create_time"]})
    return sorted(out, key=lambda x: -x["mem"])


VITAL = {"system", "system idle process", "registry", "memory compression", "secure system", "smss.exe", "csrss.exe", "wininit.exe",
         "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe"}


def is_vital(proc):
    """Processus dont l'arrêt fait planter ou redémarrer Windows, et Malryx lui-même. Le même nom ailleurs que dans Windows : non."""
    if proc["pid"] == os.getpid():
        return True
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
    return proc["name"].lower() in VITAL and (not proc["exe"] or os.path.normcase(proc["exe"]).startswith(windows))


def kill_pid(pid, born=None):
    """Arrête un processus. born : son heure de lancement, pour ne jamais arrêter un autre programme qui aurait repris son numéro.
    Renvoie True s'il ne tourne plus."""
    if psutil is None:
        return False
    try:
        p = psutil.Process(pid)
        if born is None or p.create_time() == born:
            p.kill()
            wait_exit([p])
        return True
    except psutil.NoSuchProcess:
        return True
    except psutil.AccessDenied:
        return False


def open_location(path):
    import subprocess
    if IS_WIN:          # commande écrite d'un bloc : une virgule dans le chemin ouvrirait un autre dossier
        subprocess.Popen(f'explorer /select,"{path}"')
    else:
        subprocess.Popen(["xdg-open", str(Path(path).parent)])


def open_uri(uri):
    if IS_WIN:
        os.startfile(uri)


def open_folder(path):
    import subprocess
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if IS_WIN:
        os.startfile(str(path))
    else:
        subprocess.Popen(["xdg-open", str(path)])


def set_explorer_menu(enable, command):
    """Ajoute « Analyser avec Malryx » au clic droit (fichiers, dossiers, lecteurs). HKCU : pas besoin d'admin."""
    if not IS_WIN:
        return False
    import winreg
    icon_path = command.split('"')[1] if command.startswith('"') else command
    for base in (r"Software\Classes\*\shell\Malryx", r"Software\Classes\Directory\shell\Malryx",
                 r"Software\Classes\Drive\shell\Malryx"):
        if enable:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base) as k:
                winreg.SetValueEx(k, "MUIVerb", 0, winreg.REG_SZ, "Analyser avec Malryx")
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_path)
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base + r"\command") as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, f'{command} --scan "%1"')
        else:
            for sub in (base + r"\command", base):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass
    return True
