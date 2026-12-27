"""Libération d'espace : doublons, gros fichiers oubliés, restes de désinstallation.

Toutes les suppressions passent par la Corbeille (récupérables), sauf mention contraire.
Les restes de désinstallation sont sauvegardés (dossiers déplacés + export .reg) avant suppression.
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from . import winsys
from .paths import IS_WIN, data_dir

SKIP_DIRS = {"appdata", "$recycle.bin", "system volume information", "node_modules", ".git", "__pycache__",
             "windows", "program files", "program files (x86)", "programdata", ".cache", "venv", ".venv"}


def user_roots():
    one = Path(os.environ.get("OneDrive") or Path.home() / "OneDrive")
    return winsys.unique_dirs(winsys.user_dirs(tuple(winsys.USER_DIRS)) + ([one] if one.is_dir() else []))


def _walk(roots, cancel=None):
    """(chemin, infos) de chaque fichier présent sur ce disque : ceux qui sont « en ligne uniquement » (OneDrive) n'y
    prennent pas de place, et les lire obligerait Windows à les télécharger."""
    for _, dirs, files in winsys.walk(roots, cancel):
        dirs[:] = [d for d in dirs if d.name.lower() not in SKIP_DIRS and not d.name.startswith(".")]
        for e in files:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and not winsys.cloud_only(st):
                yield e.path, st


# ---------------------------------------------------------------------------- doublons
def _hash(path, quick=False):
    """quick : début et fin du fichier seulement, assez pour écarter presque tous les fichiers différents de même taille."""
    h = hashlib.blake2b(digest_size=20)
    with open(path, "rb") as f:
        if quick:
            h.update(f.read(65536))
            f.seek(max(f.tell(), os.fstat(f.fileno()).st_size - 65536))
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.digest()


def _stamp(path):
    try:
        st = os.stat(path)
        return st.st_size, st.st_mtime_ns
    except OSError:
        return None


def _distinct(files, size):
    """Un même fichier peut avoir deux noms (lien physique, dossier vu par deux chemins) : en supprimer un ne libérerait
    rien, ou pire, supprimerait l'unique exemplaire. Renvoie {chemin : date} des fichiers réellement différents."""
    seen, out = set(), {}
    for p in files:
        try:
            st = os.stat(p)
        except OSError:
            continue
        key = (st.st_dev, st.st_ino) if st.st_ino else winsys.real(p)
        if st.st_size == size and key not in seen:
            seen.add(key); out[p] = st.st_mtime_ns
    return out


def _same(files, quick, cancel=None):
    """Regroupe par empreinte ; ne garde que les groupes d'au moins deux fichiers."""
    out = defaultdict(list)
    for p in files:
        if cancel and cancel():
            break
        try:
            out[_hash(p, quick)].append(p)
        except OSError:
            continue
    return [g for g in out.values() if len(g) > 1]


def find_duplicates(roots=None, min_size=1024 * 100, progress=None, cancel=None):
    """Groupes de fichiers identiques : taille → empreinte du début et de la fin → empreinte complète.
    Interrompue, la recherche renvoie les groupes déjà vérifiés."""
    by_size, n = defaultdict(list), 0
    for p, st in _walk(roots or user_roots(), cancel):
        if st.st_size >= min_size:
            by_size[st.st_size].append(p)
        n += 1
        if progress and n % 2000 == 0:
            progress(f"{n} fichiers inventoriés…")
    groups = []
    candidates = sorted(((s, v) for s, v in by_size.items() if len(v) > 1), reverse=True)     # les plus gros d'abord
    for i, (size, files) in enumerate(candidates):
        if cancel and cancel():
            break
        if progress and i % 20 == 0:
            progress(f"Comparaison {i}/{len(candidates)}…")
        dates = _distinct(files, size)
        for near in _same(dates, True, cancel):
            for g in _same(near, False, cancel):
                g.sort(key=dates.get)           # le plus ancien = l'original conservé
                groups.append({"size": size, "files": g, "keep": g[0], "waste": size * (len(g) - 1),
                               "stamps": {p: (size, dates[p]) for p in g}})
    return sorted(groups, key=lambda g: -g["waste"])


def still_duplicates(picks):
    """picks : [(groupe, copies à supprimer)]. Dernier contrôle juste avant la suppression : une copie n'est supprimée que
    s'il reste ailleurs un exemplaire inchangé depuis la recherche. Renvoie (à supprimer, gardées)."""
    safe, kept = [], []
    for g, copies in picks:
        same = [f for f in g["files"] if _stamp(f) == g["stamps"][f]]
        go = [c for c in copies if c in same]
        if not set(same) - set(copies):
            go = go[1:]
        safe += go
        kept += [c for c in copies if c not in go]
    return safe, kept


# ---------------------------------------------------------------------------- gros fichiers
def find_big_files(roots=None, min_mb=200, limit=300, progress=None, cancel=None):
    if not roots:
        system = os.path.normcase(os.environ.get("SystemDrive", "C:")) + os.sep
        roots = [Path.home()] + [d for d in winsys.drives((winsys.REMOVABLE, winsys.FIXED)) if os.path.normcase(str(d)) != system]
    out, n = [], 0
    now = time.time()
    for p, st in _walk(roots, cancel):
        n += 1
        if progress and n % 5000 == 0:
            progress(f"{n} fichiers parcourus…")
        if st.st_size >= min_mb * 1024 * 1024:
            last = max(st.st_mtime, st.st_atime)
            out.append({"path": p, "size": st.st_size, "modified": st.st_mtime,
                        "age_days": max(0, int((now - last) / 86400))})
    out.sort(key=lambda x: -x["size"])
    return out[:limit]


# ---------------------------------------------------------------------------- corbeille
def _bin_limit(root):
    """Taille maximale (octets) d'un élément accepté par la Corbeille du lecteur `root` ; 0 si elle ne sert pas.
    Les clés USB et les lecteurs réseau n'en ont pas."""
    import ctypes
    import winreg
    k = ctypes.windll.kernel32
    if k.GetDriveTypeW(root) != winsys.FIXED:
        return 0
    volume = ctypes.create_unicode_buffer(64)
    if not k.GetVolumeNameForVolumeMountPointW(root, volume, 64):
        return float("inf")
    guid = re.search(r"\{.*\}", volume.value)
    v = winsys.reg_values(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume"
                          + (f"\\{guid.group(0)}" if guid else ""))
    if v.get("NukeOnDelete", (0,))[0]:
        return 0
    return v["MaxCapacity"][0] * 1024 * 1024 if "MaxCapacity" in v else float("inf")


def lost_for_good(items):
    """items : [(chemin, taille)]. Ceux que Windows supprimerait DÉFINITIVEMENT au lieu de les mettre à la Corbeille."""
    if not IS_WIN:
        return []
    limits, out = {}, []
    for p, size in items:
        root = os.path.splitdrive(os.path.abspath(p))[0] + "\\"
        if root not in limits:
            limits[root] = _bin_limit(root)
        if size > limits[root]:
            out.append(p)
    return out


def recycle(paths):
    """Envoie vers la Corbeille (Windows) ; sinon suppression classique. Renvoie (ok, erreurs)."""
    paths = [str(p) for p in paths if os.path.exists(p)]
    if not paths:
        return 0, []
    if IS_WIN:
        import ctypes
        from ctypes import wintypes

        class SHFILEOPSTRUCTW(ctypes.Structure):
            _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT), ("pFrom", wintypes.LPCWSTR),
                        ("pTo", wintypes.LPCWSTR), ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", wintypes.BOOL),
                        ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", wintypes.LPCWSTR)]
        ok, errors = 0, []
        for p in paths:  # un par un pour savoir lesquels ont échoué
            op = SHFILEOPSTRUCTW(None, 3, os.path.abspath(p) + "\0\0", None, 0x0040 | 0x0010 | 0x0004 | 0x0400, False, None, None)
            if ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op)) == 0 and not os.path.exists(p):
                ok += 1
            else:
                errors.append(p)
        return ok, errors
    ok, errors = 0, []
    for p in paths:
        try:
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
            ok += 1
        except OSError:
            errors.append(p)
    return ok, errors


def recycle_all(paths, progress=None):
    """Corbeille, avec une demande d'autorisation unique pour les éléments protégés. Renvoie (ok, [(chemin, raison)])."""
    from . import elevate
    if progress:
        progress("Envoi à la Corbeille…")
    ok, errors = recycle(paths)
    denied = [p for p in errors if elevate.needs_admin(p)]
    why = {p: "accès refusé" if p in denied else "ouvert dans un autre programme ?" for p in errors}
    if denied and elevate.available():
        if progress:
            progress("Autorisation administrateur demandée par Windows…")
        reason = "accès refusé, même en administrateur"
        try:
            elevate.run("recycle", paths=denied)
        except elevate.Cancelled:
            reason = "autorisation administrateur refusée"
        except OSError as e:
            reason = str(e)
        for p in denied:
            if os.path.lexists(p):
                why[p] = reason
            else:
                ok += 1; del why[p]
    return ok, list(why.items())


def explain_errors(errors, limit=6):
    if not errors:
        return ""
    return (f"\n\n{len(errors)} non supprimé(s) :\n" + "\n".join(f"• {os.path.basename(p) or p} : {w}" for p, w in errors[:limit]) +
            (f"\n… et {len(errors) - limit} autre(s)" if len(errors) > limit else ""))


# ---------------------------------------------------------------------------- restes de désinstallation
KEEP_NAMES = {
    "microsoft", "windows", "windowsapps", "packages", "common files", "internet explorer", "windows defender",
    "windows nt", "windows mail", "windows media player", "windows photo viewer", "windows portable devices",
    "windows sidebar", "windowspowershell", "reference assemblies", "msbuild", "dotnet", "microsoft.net",
    "intel", "amd", "nvidia", "nvidia corporation", "realtek", "temp", "comms", "connecteddevicesplatform",
    "d3dscache", "crashdumps", "virtualstore", "programs", "publishers", "package cache", "regid.1991-06.com.microsoft",
    "ssh", "usoshared", "uso", "soft", "malryx", "google", "mozilla", "adobe", "apple", "oracle", "java", "python",
    "pip", "npm", "nuget", "jetbrains", "github", "zoom", "steam", "epic games", "chocolatey", "winget", "docker",
    "git", "code", "visual studio", "dell", "hp", "lenovo", "asus", "acer", "msi", "logitech", "synaptics",
    "elevateddiagnostics", "history", "identities", "fontcache", "squirreltemp", "cache", "diagnostics", "device stage",
    "desktop.ini", "default", "all users", "public", "application data", "start menu", "templates", "favorites",
}


def installed_programs():
    if not IS_WIN:
        return []
    import winreg
    out = []
    for hive, key in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                      (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall")):
        try:
            with winreg.OpenKey(hive, key) as k:
                for i in range(winreg.QueryInfoKey(k)[0]):
                    try:
                        with winreg.OpenKey(k, winreg.EnumKey(k, i)) as sk:
                            def val(n):
                                try:
                                    return str(winreg.QueryValueEx(sk, n)[0])
                                except OSError:
                                    return ""
                            name = val("DisplayName")
                            if name:
                                out.append({"name": name, "publisher": val("Publisher"), "location": val("InstallLocation"),
                                            "version": val("DisplayVersion")})
                    except OSError:
                        continue
        except OSError:
            continue
    return out


def _tokens(text):
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if len(t) >= 4}


def _dir_info(d):
    """(taille, date du fichier le plus récent) d'un dossier, en un seul passage."""
    total, newest = 0, 0
    for _, _, files in winsys.walk([d]):
        for e in files:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            total += st.st_size; newest = max(newest, st.st_mtime)
    return total, newest or os.stat(d).st_mtime


def find_leftovers(progress=None, cancel=None):
    """Dossiers et clés de registre de logiciels qui ne sont plus installés (approche prudente)."""
    if not IS_WIN:
        return []
    progs = installed_programs()
    known = set()
    locations = set()
    for p in progs:
        known |= _tokens(p["name"]) | _tokens(p["publisher"])
        location = p["location"].strip('" ').rstrip("\\/")          # certains logiciels l'écrivent entre guillemets
        if location:
            locations.add(os.path.normcase(location))
    try:
        import psutil
        running = {os.path.normcase(os.path.dirname(x.info["exe"])) for x in psutil.process_iter(["exe"]) if x.info["exe"]}
    except Exception:
        running = set()

    env = os.environ.get
    bases = [Path(env("ProgramFiles", r"C:\Program Files")), Path(env("ProgramFiles(x86)", r"C:\Program Files (x86)")),
             Path(env("ProgramData", r"C:\ProgramData")), Path(env("APPDATA", "")), Path(env("LOCALAPPDATA", ""))]
    found = []
    now = time.time()
    for base in bases:
        if not base.exists() or str(base) in ("", "."):
            continue
        if progress:
            progress(f"Analyse de {base}…")
        try:
            entries = list(base.iterdir())
        except OSError:
            continue
        for d in entries:
            if cancel and cancel():
                return found
            if not d.is_dir():
                continue
            low = d.name.lower()
            if low in KEEP_NAMES or low.startswith((".", "microsoft", "windows", "{")) or _tokens(d.name) & known:
                continue
            nd = os.path.normcase(str(d))
            if any(loc.startswith(nd) or nd.startswith(loc) for loc in locations):
                continue
            if any(r.startswith(nd) for r in running):
                continue
            try:
                size, mtime = _dir_info(d)
            except OSError:
                continue
            if now - mtime < 90 * 86400:
                continue  # utilisé récemment : probablement encore utile
            found.append({"kind": "dossier", "path": str(d), "size": size,
                          "age_days": int((now - mtime) / 86400)})
    # clés HKCU\Software\<Éditeur> orphelines
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software") as k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                name = winreg.EnumKey(k, i)
                low = name.lower()
                if low in KEEP_NAMES or low.startswith(("microsoft", "windows", "classes", "policies", "wow6432", "appdatalow",
                                                         "clients", "registeredapplications", "malryx")):
                    continue
                if _tokens(name) & known or not _tokens(name):
                    continue
                found.append({"kind": "registre", "path": f"HKCU\\Software\\{name}", "size": 0, "age_days": None})
    except OSError:
        pass
    return sorted(found, key=lambda x: -x["size"])


def remove_leftovers(items, progress=None):
    """Sauvegarde puis supprime. Dossiers → Corbeille ; registre → export .reg dans le dossier de Malryx."""
    backup = data_dir("sauvegardes_restes")
    ok, errors = 0, []
    folders = [i["path"] for i in items if i["kind"] == "dossier"]
    n, errs = recycle_all(folders, progress)
    ok += n; errors += errs
    for it in items:
        if it["kind"] != "registre":
            continue
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", it["path"])
        reg_file = backup / f"{datetime.now():%Y%m%d_%H%M%S}_{safe}.reg"
        exp = subprocess.run(["reg", "export", it["path"], str(reg_file), "/y"], capture_output=True, stdin=subprocess.DEVNULL, creationflags=0x08000000)
        if exp.returncode != 0:
            errors.append((it["path"], "sauvegarde impossible")); continue
        rm = subprocess.run(["reg", "delete", it["path"], "/f"], capture_output=True, stdin=subprocess.DEVNULL, creationflags=0x08000000)
        if rm.returncode == 0:
            ok += 1
        else:
            errors.append((it["path"], "suppression refusée"))
    return ok, errors
