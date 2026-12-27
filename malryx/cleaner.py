"""Nettoyage des fichiers inutiles : standard (temporaires, caches, corbeille) et approfondi
(Windows.old, journaux, cache de distribution, vidages mémoire, composants obsolètes)."""
import os
import shutil
import subprocess
import time
from pathlib import Path

from . import privacy, winsys
from .paths import IS_WIN, in_own_dir

NO_WINDOW = 0x08000000 if IS_WIN else 0
OLD_WINDOWS = "Ancienne installation de Windows (Windows.old)"
PERSONAL = ("Corbeille", OLD_WINDOWS)       # peuvent contenir des fichiers que l'utilisateur voudrait encore récupérer


def _env(k, d=""):
    return Path(os.environ.get(k, d))


def categories(deep=False):
    la, win = _env("LOCALAPPDATA"), _env("SystemRoot", r"C:\Windows")
    sysdrive = Path(os.environ.get("SystemDrive", "C:") + "\\")
    cats = {
        "Fichiers temporaires de l'utilisateur": [_env("TEMP")],
        "Fichiers temporaires de Windows": [win / "Temp"],
        **{f"Cache de {b['name']}": privacy.trace_paths(b, "Cache", CACHES) for b in privacy.browsers()},
        "Cache des miniatures": [la / r"Microsoft\Windows\Explorer"],
        "Rapports d'erreurs et vidages": [la / "CrashDumps", _env("PROGRAMDATA", r"C:\ProgramData") / r"Microsoft\Windows\WER\ReportArchive"],
        "Cache de Windows Update": [win / r"SoftwareDistribution\Download"],
    }
    deep_cats = {
        OLD_WINDOWS: [sysdrive / "Windows.old"],
        "Journaux de Windows": [win / "Logs" / "CBS", win / "Logs" / "DISM", win / "Panther"],
        "Cache d'optimisation de distribution": [win / r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
                                                 win / r"SoftwareDistribution\DeliveryOptimization"],
        "Vidages mémoire du système": [win / "Minidump", win / "MEMORY.DMP", win / "LiveKernelReports"],
        "Fichiers d'installation de pilotes obsolètes": [win / r"System32\DriverStore\Temp"],
    }
    if not IS_WIN:
        cats = {"Cache utilisateur": [Path.home() / ".cache"]}  # hors Windows : uniquement pour le développement
        deep_cats = {"Journaux système": [Path("/var/log/journal")]}
    if deep:
        cats.update(deep_cats)
    return {k: [p for p in v if str(p) not in ("", ".") and p.exists()] for k, v in cats.items()}


CACHES = ("Cache", "Code Cache", "GPUCache", "cache2", "startupCache", "thumbnails")
DEEP_NAMES = {OLD_WINDOWS, "Journaux de Windows", "Cache d'optimisation de distribution",
              "Vidages mémoire du système", "Fichiers d'installation de pilotes obsolètes", "Journaux système"}


DISM = "Composants Windows obsolètes (DISM)"


def wants_admin(name):
    """Catégories situées dans les dossiers de Windows : un utilisateur standard ne peut pas les supprimer."""
    return name in DEEP_NAMES or name in ("Fichiers temporaires de Windows", "Cache de Windows Update", DISM)


def clean_all(names, progress=None):
    """Nettoie ; les catégories de Windows passent par une demande d'autorisation. Renvoie (octets, avertissement ou None)."""
    from . import elevate
    adm = [n for n in names if wants_admin(n)] if elevate.available() else []
    freed, warn = clean([n for n in names if n not in adm], progress), None
    if adm:
        if progress:
            progress("Autorisation administrateur demandée par Windows, puis nettoyage des dossiers système…")
        try:
            code = elevate.run("clean", names=adm)
            if elevate.FREED <= code < 2 * elevate.FREED:
                freed += (code - elevate.FREED) * 1_000_000
            else:
                warn = "le nettoyage des dossiers système a échoué"
        except elevate.Cancelled:
            warn = "dossiers système non nettoyés (autorisation refusée)"
        except OSError as e:
            warn = f"dossiers système non nettoyés : {e}"
    return freed, warn


def _in_use(d):
    """Dossier temporaire d'un programme en un seul fichier (PyInstaller, comme Malryx lui-même) : il vit tant que le
    programme tourne, même plusieurs jours. Il n'est supprimé que s'il date d'avant le démarrage de Windows."""
    if not d.name.startswith("_MEI"):
        return in_own_dir(d.path)
    try:
        import psutil
        return d.stat(follow_symlinks=False).st_ctime > psutil.boot_time()
    except Exception:
        return True


def _files(category, root):
    """(chemin, infos) des fichiers à supprimer. Un fichier temporaire de moins de 24 h est laissé : il peut servir
    (installation, téléchargement, application ouverte)."""
    if root.is_file():
        yield str(root), root.stat()
        return
    temp, thumbs, now = "temporaires" in category.lower(), root.name == "Explorer", time.time()
    for _, dirs, files in winsys.walk([root]):
        if temp:
            dirs[:] = [d for d in dirs if not _in_use(d)]
        for f in files:
            if thumbs and not f.name.lower().startswith("thumbcache"):
                continue
            try:
                st = f.stat(follow_symlinks=False)
            except OSError:
                continue
            if not temp or now - max(st.st_mtime, st.st_ctime) >= 86400:
                yield f.path, st


def analyse(deep=False):
    res = []
    for name, roots in categories(deep).items():
        size = count = 0
        for r in roots:
            for _, st in _files(name, r):
                size += st.st_size; count += 1
        res.append({"name": name, "size": size, "count": count, "deep": name in DEEP_NAMES})
    res.append({"name": "Corbeille", "size": recycle_bin_size(), "count": None, "deep": False})
    if deep and IS_WIN:
        res.append({"name": DISM, "size": 0, "count": None, "deep": True,
                    "note": "taille connue après nettoyage"})
    return res


def _force_remove_tree(path):
    """Windows.old appartient à TrustedInstaller : on reprend la propriété avant suppression (admin requis)."""
    p = str(path)
    subprocess.run(["takeown", "/F", p, "/R", "/A", "/D", "O"], capture_output=True, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    subprocess.run(["takeown", "/F", p, "/R", "/A", "/D", "Y"], capture_output=True, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    subprocess.run(["icacls", p, "/grant", "*S-1-5-32-544:F", "/T", "/C", "/Q"], capture_output=True, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    shutil.rmtree(p, ignore_errors=True)


def clean(names, progress=None):
    freed = 0
    cats = categories(deep=True)
    for name in names:
        if progress:
            progress(f"Nettoyage : {name}…")
        if name == "Corbeille":
            freed += recycle_bin_size()
            empty_recycle_bin()
            continue
        if name == DISM:
            if IS_WIN:
                try:
                    subprocess.run(["Dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                                   capture_output=True, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW, timeout=3600)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            continue
        for r in cats.get(name, []):
            if r.name.lower() == "windows.old" and IS_WIN:
                before = sum(st.st_size for _, st in _files(name, r))
                _force_remove_tree(r)
                freed += before if not r.exists() else 0
                continue
            for f, st in _files(name, r):
                try:
                    os.remove(f)
                    freed += st.st_size
                except OSError:
                    continue
            if r.name != "Explorer" and r.is_dir():
                for dirpath, dirs, _ in os.walk(r, topdown=False):
                    for d in dirs:              # dossier vide et tout neuf : un programme va peut-être s'en servir
                        p = os.path.join(dirpath, d)
                        try:
                            if "temporaires" not in name.lower() or time.time() - os.lstat(p).st_ctime >= 86400:
                                os.rmdir(p)
                        except OSError:
                            pass
    return freed


def recycle_bin_size():
    if not IS_WIN:
        return 0
    import ctypes
    from ctypes import wintypes

    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("i64Size", ctypes.c_longlong), ("i64NumItems", ctypes.c_longlong)]
    info = SHQUERYRBINFO(); info.cbSize = ctypes.sizeof(info)
    ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
    return info.i64Size


def empty_recycle_bin():
    if IS_WIN:
        import ctypes
        ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x1 | 0x2 | 0x4)


def human(n):
    n = n or 0
    for u in ("o", "Ko", "Mo", "Go"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "o" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} To"
