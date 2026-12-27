"""Confidentialité : traces de navigation, télémétrie et publicités Windows, accès webcam/micro,
destructeur de fichiers."""
import contextlib
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import threading
from datetime import datetime
from pathlib import Path

from .paths import IS_WIN, data_dir

NO_WINDOW = 0x08000000 if IS_WIN else 0

try:
    import psutil
except ImportError:
    psutil = None


# ---------------------------------------------------------------------------- navigateurs
def _browser(name, exe, base, cache=None, kind="chromium"):
    """cache : Opera et Firefox rangent leur cache dans un autre dossier que le reste du profil."""
    return {"name": name, "exe": exe, "base": Path(base), "cache": Path(cache or base), "kind": kind}


def browsers():
    la, ra = Path(os.environ.get("LOCALAPPDATA", "")), Path(os.environ.get("APPDATA", ""))
    if IS_WIN:
        lst = [
            _browser("Google Chrome", "chrome.exe", la / "Google/Chrome/User Data"),
            _browser("Microsoft Edge", "msedge.exe", la / "Microsoft/Edge/User Data"),
            _browser("Brave", "brave.exe", la / "BraveSoftware/Brave-Browser/User Data"),
            _browser("Vivaldi", "vivaldi.exe", la / "Vivaldi/User Data"),
            _browser("Opera", "opera.exe", ra / "Opera Software/Opera Stable", la / "Opera Software/Opera Stable"),
            _browser("Opera GX", "opera.exe", ra / "Opera Software/Opera GX Stable", la / "Opera Software/Opera GX Stable"),
            _browser("Mozilla Firefox", "firefox.exe", ra / "Mozilla/Firefox/Profiles", la / "Mozilla/Firefox/Profiles", "firefox"),
        ]
    else:               # développement
        home = Path.home()
        lst = [_browser("Google Chrome", "chrome", home / ".config/google-chrome"),
               _browser("Mozilla Firefox", "firefox", home / ".mozilla/firefox", home / ".cache/mozilla/firefox", "firefox")]
    return [b for b in lst if b["base"].exists()]


TRACE_FILES = {
    "chromium": {"Historique": ["History", "History-journal", "Visited Links", "Top Sites", "Top Sites-journal", "Shortcuts"],
                 "Cookies": ["Network/Cookies", "Network/Cookies-journal", "Cookies", "Cookies-journal"],
                 "Cache": ["Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage"],
                 "Sessions": ["Sessions", "Current Session", "Last Session", "Current Tabs", "Last Tabs"]},
    "firefox": {"Historique": ["places.sqlite", "places.sqlite-wal", "formhistory.sqlite"],
                "Cookies": ["cookies.sqlite", "cookies.sqlite-wal"],
                "Cache": ["cache2", "startupCache", "thumbnails"],
                "Sessions": ["sessionstore.jsonlz4", "sessionstore-backups"]},
}
# Firefox : places.sqlite contient aussi les favoris → on ne supprime que l'historique via SQL
FIREFOX_HISTORY_SQL = ("DELETE FROM moz_historyvisits; DELETE FROM moz_places WHERE id NOT IN "
                       "(SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL);")


def _profiles(b, base):
    """Dossiers des profils : Default, Profile 1… (Opera n'en a parfois qu'un : son dossier principal)."""
    subs = [p for p in base.iterdir() if p.is_dir()] if base.is_dir() else []
    if b["kind"] == "firefox":
        return subs
    return ([base] if b["name"].startswith("Opera") else []) + \
        [p for p in subs if p.name in ("Default", "Guest Profile") or p.name.startswith("Profile ")]


def trace_paths(b, kind, names=None):
    """Fichiers et dossiers présents d'une sorte de traces, dans tous les profils du navigateur."""
    bases = {b["base"], b["cache"]} if kind == "Cache" else {b["base"]}
    return [p / n for base in bases for p in _profiles(b, base) for n in names or TRACE_FILES[b["kind"]].get(kind, []) if (p / n).exists()]


def _size(p):
    if p.is_file():
        return p.stat().st_size
    total = 0
    for dp, _, fs in os.walk(p):
        for f in fs:
            try:
                total += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return total


def browser_running(b):
    if psutil is None:
        return False
    return any((p.info["name"] or "").lower() == b["exe"] for p in psutil.process_iter(["name"]))


def browser_traces():
    out = []
    for b in browsers():
        out.append({"browser": b["name"], "running": browser_running(b),
                    "items": {kind: sum(map(_size, trace_paths(b, kind))) for kind in TRACE_FILES[b["kind"]]}})
    return out


def clean_browser(browser_name, kinds):
    b = next((x for x in browsers() if x["name"] == browser_name), None)
    if not b:
        return 0
    if browser_running(b):
        raise RuntimeError(f"Fermez {browser_name} avant de nettoyer ses traces.")
    freed = 0
    for kind in kinds:
        for p in trace_paths(b, kind):
            try:
                before = _size(p)
                if p.name == "places.sqlite":
                    with contextlib.closing(sqlite3.connect(str(p))) as con:
                        con.executescript(FIREFOX_HISTORY_SQL)
                        con.commit(); con.execute("VACUUM")
                elif p.name.startswith("places.sqlite-"):       # journal : la base l'intègre elle-même
                    continue
                else:
                    shutil.rmtree(p) if p.is_dir() else p.unlink()
                freed += max(0, before - (_size(p) if p.exists() else 0))
            except (OSError, sqlite3.Error):
                continue
    return freed


# ---------------------------------------------------------------------------- télémétrie / publicités
CDM = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
TWEAKS = [
    # id, titre, description, ruche, clé, valeur, donnée « privée », admin
    ("ads_id", "Identifiant publicitaire", "Les applications ne peuvent plus vous suivre pour vous montrer des publicités ciblées.",
     "HKCU", r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0, False),
    ("tailored", "Expériences personnalisées", "Microsoft n'utilise plus vos données de diagnostic pour des conseils et publicités.",
     "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0, False),
    ("tips", "Suggestions et publicités dans Windows", "Plus de suggestions d'applications dans le menu Démarrer ni d'astuces publicitaires.",
     "HKCU", CDM, "SystemPaneSuggestionsEnabled", 0, False),
    ("tips2", "Applications installées sans demander", "Windows n'installe plus d'applications « suggérées » en arrière-plan.",
     "HKCU", CDM, "SilentInstalledAppsEnabled", 0, False),
    ("lock_ads", "Publicités sur l'écran de verrouillage", "Désactive les astuces et publicités de l'écran de verrouillage.",
     "HKCU", CDM, "RotatingLockScreenOverlayEnabled", 0, False),
    ("settings_ads", "Contenu suggéré dans les Paramètres", "Plus de contenu promotionnel dans l'application Paramètres.",
     "HKCU", CDM, "SubscribedContent-338393Enabled", 0, False),
    ("track_progs", "Suivi des lancements d'applications", "Windows ne mémorise plus les applications que vous ouvrez.",
     "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", 0, False),
    ("feedback", "Demandes de commentaires", "Windows ne vous demande plus votre avis.",
     "HKCU", r"Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", 0, False),
    ("telemetry", "Télémétrie Windows (niveau minimal)", "Réduit les données de diagnostic envoyées à Microsoft au minimum autorisé.",
     "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0, True),
    ("activity", "Historique des activités", "Windows n'enregistre plus l'historique de vos activités.",
     "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0, True),
    ("diagtrack", "Service de télémétrie (DiagTrack)", "Arrête et désactive le service « Expériences des utilisateurs connectés et télémétrie ».",
     "SERVICE", "DiagTrack", None, None, True),
]
BACKUP = data_dir("confidentialite_sauvegarde.json")


def _hive(h):
    import winreg
    return winreg.HKEY_CURRENT_USER if h == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def _read(h, key, name):
    import winreg
    try:
        with winreg.OpenKey(_hive(h), key) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def _service_start(name):
    v = _read("HKLM", rf"SYSTEM\CurrentControlSet\Services\{name}", "Start")
    return v  # 2 auto, 3 manuel, 4 désactivé


def tweak_states():
    if not IS_WIN:
        return [{"id": t[0], "title": t[1], "desc": t[2], "admin": t[7], "applied": False, "available": False} for t in TWEAKS]
    out = []
    for tid, title, desc, hive, key, name, private, admin in TWEAKS:
        if hive == "SERVICE":
            st = _service_start(key)
            applied, avail = st == 4, st is not None
        else:
            cur = _read(hive, key, name)
            applied, avail = cur == private, True
        out.append({"id": tid, "title": title, "desc": desc, "admin": admin, "applied": applied, "available": avail})
    return out


def _saved():
    """Valeurs d'origine des réglages modifiés ; vide si le fichier est abîmé."""
    try:
        d = json.loads(BACKUP.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _tweak(tid):
    return next(t for t in TWEAKS if t[0] == tid)


def _current(tid):
    _, _, _, hive, key, name, _, _ = _tweak(tid)
    return _service_start(key) if hive == "SERVICE" else _read(hive, key, name)


def _put(tid, value):
    """Écrit la valeur d'un réglage ; None : celle de Windows par défaut."""
    import winreg
    _, _, _, hive, key, name, _, _ = _tweak(tid)
    if hive == "SERVICE":
        def sc(*args):
            return subprocess.run(["sc", *args], capture_output=True, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW).returncode
        if value == 4:
            sc("stop", key)
        if sc("config", key, "start=", {3: "demand", 4: "disabled"}.get(value, "auto")):
            raise PermissionError("droits administrateur requis")
        if value != 4:
            sc("start", key)
        return
    with winreg.CreateKeyEx(_hive(hive), key, 0, winreg.KEY_SET_VALUE) as k:
        if value is None:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(value))


def put_tweaks(values):
    """Partie exécutée en administrateur : seulement les réglages connus qui concernent tout le PC."""
    for t in TWEAKS:
        if t[7] and t[0] in values:
            try:
                _put(t[0], values[t[0]])
            except OSError:
                continue


def apply_tweaks(ids, enable=True, progress=None):
    """Applique des réglages confidentiels (True) ou remet les valeurs d'origine (False). Ceux qui concernent tout le PC passent par
    une seule demande d'autorisation de Windows, sans relancer Malryx. Renvoie {réglage : raison} de ceux qui n'ont pas changé."""
    from . import elevate
    backup, failed, later = _saved(), {}, {}

    def save():
        BACKUP.write_text(json.dumps(backup, indent=2), encoding="utf-8")
    fresh = [t for t in ids if enable and t not in backup]
    for tid in fresh:
        backup[tid] = _current(tid)
    if fresh:
        save()                      # avant d'y toucher : l'original n'est jamais perdu, même si Malryx s'arrête ici
    values = {tid: ((4 if _tweak(tid)[3] == "SERVICE" else _tweak(tid)[6]) if enable else backup.get(tid)) for tid in ids}
    for tid, value in values.items():
        try:
            _put(tid, value)
        except PermissionError:
            later[tid] = value
        except OSError as e:
            failed[tid] = str(e)
    if later and elevate.available():
        if progress:
            progress("Autorisation administrateur demandée par Windows…")
        reason = "refusé par Windows, même en administrateur"
        try:
            elevate.run("tweaks", values=later)
        except elevate.Cancelled:
            reason = "autorisation administrateur refusée"
        except OSError as e:
            reason = str(e)
        for tid, value in later.items():
            if _current(tid) != value and not (value is None and _tweak(tid)[3] == "SERVICE"):
                failed[tid] = reason
    else:
        failed.update(dict.fromkeys(later, "droits administrateur requis"))
    for tid in ids:
        if (tid in failed) == enable and (enable is False or tid in fresh):
            backup.pop(tid, None)   # rien n'a été modifié, ou tout est remis comme avant : plus rien à retenir
    save()
    return failed


# ---------------------------------------------------------------------------- webcam / micro
CAP = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"


def _filetime(v):
    try:
        return datetime.fromtimestamp((v - 116444736000000000) / 1e7) if v else None
    except (TypeError, ValueError, OverflowError, OSError):         # valeur du registre abîmée
        return None


def device_access(device):
    """Applications ayant utilisé « webcam » ou « microphone » (registre CapabilityAccessManager)."""
    if not IS_WIN:
        return []
    import winreg
    out = []

    def scan(root, sub, packaged):
        try:
            with winreg.OpenKey(root, sub) as k:
                for i in range(winreg.QueryInfoKey(k)[0]):
                    name = winreg.EnumKey(k, i)
                    if name == "NonPackaged":
                        continue
                    try:
                        with winreg.OpenKey(k, name) as ak:
                            start = winreg.QueryValueEx(ak, "LastUsedTimeStart")[0]
                            stop = winreg.QueryValueEx(ak, "LastUsedTimeStop")[0]
                    except OSError:
                        continue
                    app = name.replace("#", "\\") if not packaged else name.split("_")[0]
                    out.append({"app": app, "name": Path(app).name if not packaged else app,
                                "in_use": bool(start) and stop == 0, "last": _filetime(stop or start)})
        except OSError:
            pass
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        scan(root, rf"{CAP}\{device}", True)
        scan(root, rf"{CAP}\{device}\NonPackaged", False)
    out.sort(key=lambda x: (not x["in_use"], -(x["last"].timestamp() if x["last"] else 0)))
    return out


class DeviceMonitor:
    """Alerte dès qu'une application commence à utiliser la caméra ou le micro."""

    def __init__(self, settings, emit):
        self.settings, self.emit = settings, emit
        self.stop_evt = None
        self.active = set()

    def _loop(self, stop):
        while not stop.wait(3):
            if self.settings["camera_monitor"]:
                now = set()
                for dev, label in (("webcam", "caméra"), ("microphone", "micro")):
                    for a in device_access(dev):
                        if a["in_use"]:
                            key = (dev, a["app"])
                            now.add(key)
                            allowed = a["name"].lower() in {x.lower() for x in self.settings["camera_allowed"]}
                            if key not in self.active and not allowed:
                                self.emit("device_access", {"device": label, "app": a["app"], "name": a["name"]})
                self.active = now

    def start(self):
        if IS_WIN and self.stop_evt is None:
            self.stop_evt = threading.Event()
            threading.Thread(target=self._loop, args=(self.stop_evt,), daemon=True, name="device-monitor").start()

    def stop(self):
        if self.stop_evt:
            self.stop_evt.set()
            self.stop_evt = None


# ---------------------------------------------------------------------------- destructeur
def is_ssd(path):
    drive = os.path.splitdrive(os.path.abspath(path))[0].rstrip(":")
    if not IS_WIN or len(drive) != 1:           # lecteur réseau : inconnu
        return False
    from . import winsys
    rows = winsys._ps_json(f"(Get-Partition -DriveLetter {drive} | Get-Disk | Get-PhysicalDisk).MediaType", timeout=20)
    return any(str(r) in ("SSD", "4") for r in rows)


def _is_link(p):
    return os.path.islink(p) or os.path.isjunction(p)


def _left(paths):
    return [f for p in paths for f in ([os.path.join(dp, x) for dp, _, fs in os.walk(p) for x in fs]
                                       if os.path.isdir(p) else [str(p)] if os.path.lexists(p) else [])]


def shred_all(paths, passes=1, progress=None):
    """shred(), puis une demande d'autorisation unique pour les fichiers protégés. Renvoie (fichiers, erreurs)."""
    from . import elevate
    done, errors = shred(paths, passes, progress)
    denied = [p for p in paths if os.path.lexists(p) and elevate.needs_admin(p)] if elevate.available() else []
    if denied:
        if progress:
            progress("Autorisation administrateur demandée par Windows…")
        before, reason = _left(denied), "accès refusé, même en administrateur"
        try:
            elevate.run("shred", paths=[str(p) for p in denied], passes=passes)
        except elevate.Cancelled:
            reason = "autorisation administrateur refusée"
        except OSError as e:
            reason = str(e)
        after = _left(denied)
        done += max(0, len(before) - len(after))
        errors = [e for e in errors if not any(e.startswith(f + " (") for f in before)] + [f"{f} ({reason})" for f in after]
    return done, errors


def shred(paths, passes=1, progress=None):
    """Écrase le contenu (données aléatoires), renomme, tronque puis supprime. Renvoie (fichiers, erreurs).
    Un lien vers un autre endroit est seulement retiré : ce qu'il désigne n'a pas été choisi et n'est jamais touché."""
    from . import ransomware
    files, links = [], []
    for p in map(Path, paths):
        if _is_link(p):
            links.append(p)
        elif p.is_dir():
            for dp, dirs, fs in os.walk(p):
                inner = [d for d in dirs if _is_link(Path(dp) / d)]
                links += [Path(dp) / d for d in inner]
                dirs[:] = [d for d in dirs if d not in inner]
                for f in fs:
                    (links if _is_link(Path(dp) / f) else files).append(Path(dp) / f)
        elif p.exists():
            files.append(p)
    done, errors = 0, []
    for ln in links:
        try:
            os.unlink(ln)
            done += 1
        except OSError as e:
            errors.append(f"{ln} ({e})")
    for i, f in enumerate(files):
        if progress:
            progress(f"Destruction {i + 1}/{len(files)} : {f.name}")
        try:
            st = f.stat()
            size = st.st_size
            if st.st_nlink > 1:
                errors.append(f"{f} (gardé : le même fichier existe aussi sous un autre nom sur ce disque)")
                continue
            if not os.access(f, os.W_OK):
                os.chmod(f, 0o600)          # attribut « lecture seule »
            ransomware.ours(f)              # ces écritures aléatoires ressemblent à un chiffrement : ne pas s'alerter soi-même
            with open(f, "r+b", buffering=0) as fh:
                for _ in range(max(1, passes)):
                    fh.seek(0)
                    left = size
                    while left > 0:
                        n = min(left, 1 << 20)
                        fh.write(secrets.token_bytes(n))
                        left -= n
                    os.fsync(fh.fileno())
                fh.truncate(0)
            new = f.with_name(secrets.token_hex(8))
            ransomware.ours(new)
            f.rename(new)
            new.unlink()
            done += 1
        except OSError as e:
            errors.append(f"{f} ({e})")
    for p in map(Path, paths):  # dossiers vides restants
        if p.is_dir() and not _is_link(p):
            for dp, dirs, _ in os.walk(p, topdown=False):
                for d in dirs:
                    try:
                        os.rmdir(os.path.join(dp, d))
                    except OSError:
                        pass
            try:
                p.rmdir()
            except OSError:
                pass
    return done, errors
