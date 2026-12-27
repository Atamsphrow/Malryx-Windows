"""Performances : temps de démarrage, impact des programmes au démarrage, mode veille des applications,
mise à jour des logiciels (winget), santé du disque et du système."""
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from . import winsys
from .paths import IS_WIN, data_dir

try:
    import psutil
except ImportError:
    psutil = None

NO_WINDOW = 0x08000000 if IS_WIN else 0


# ---------------------------------------------------------------------------- démarrage
def boot_info():
    """Durée des derniers démarrages (journal Diagnostics-Performance, admin) + allumé depuis."""
    info = {"uptime_h": None, "boot_ms": [], "last_boot": None}
    if psutil:
        bt = psutil.boot_time()
        info["last_boot"] = datetime.fromtimestamp(bt).isoformat(timespec="minutes")
        info["uptime_h"] = round((time.time() - bt) / 3600, 1)
    if IS_WIN:
        rows = winsys._ps_json(
            "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';Id=100} "
            "-MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { $x=[xml]$_.ToXml(); "
            "[pscustomobject]@{Date=$_.TimeCreated.ToString('s'); Ms=[int]($x.Event.EventData.Data | Where-Object Name -eq 'BootTime').'#text'} }")
        info["boot_ms"] = [r for r in rows if r.get("Ms")]
    return info


def startup_impact(items):
    """Impact estimé de chaque élément de démarrage (CPU consommé depuis l'ouverture de session, mémoire, taille)."""
    procs = {}
    if psutil:
        for p in psutil.process_iter(["exe", "cpu_times", "memory_info"]):
            try:
                exe = os.path.normcase(p.info["exe"] or "")
                if exe:
                    cpu = sum(p.info["cpu_times"][:2]) if p.info["cpu_times"] else 0
                    mem = p.info["memory_info"].rss if p.info["memory_info"] else 0
                    c, m = procs.get(exe, (0, 0))
                    procs[exe] = (c + cpu, m + mem)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    out = []
    for it in items:
        exe = os.path.normcase(it.get("exe") or "")
        cpu, mem = procs.get(exe, (0, 0))
        try:
            size = os.path.getsize(exe) if exe else 0
        except OSError:
            size = 0
        score = cpu / 10 + mem / 50e6 + size / 30e6
        impact = "Élevé" if score > 6 else "Moyen" if score > 2 else "Faible" if exe else "Inconnu"
        out.append({**it, "impact": impact, "cpu_s": round(cpu, 1), "mem_mb": round(mem / 1e6), "running": exe in procs})
    return out


# ---------------------------------------------------------------------------- mode veille
PROTECTED_PROCS = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe",
    "searchhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe", "runtimebroker.exe", "msmpeng.exe",
    "audiodg.exe", "conhost.exe", "malryx.exe", "python.exe", "pythonw.exe", "clamd.exe", "adb.exe", "spoolsv.exe",
    "securityhealthsystray.exe", "securityhealthservice.exe", "textinputhost.exe", "lockapp.exe", "nvcontainer.exe",
    "rtkauduservice64.exe", "systemsettings.exe", "applicationframehost.exe", "widgets.exe", "onedrive.exe",
    "spotify.exe", "vlc.exe", "teams.exe", "ms-teams.exe", "zoom.exe", "discord.exe", "obs64.exe",
}


HEAVY = 150e6           # mémoire (tous processus réunis) à partir de laquelle une application vaut la peine d'être endormie


def _window_pid():
    """Processus de la fenêtre utilisée en ce moment. Les applications du Microsoft Store sont affichées par un programme de Windows
    (ApplicationFrameHost) : c'est alors la fenêtre qu'il contient qui désigne la vraie application."""
    if not IS_WIN:
        return None
    import ctypes
    from ctypes import wintypes
    user = ctypes.WinDLL("user32")
    user.GetForegroundWindow.restype = wintypes.HWND
    user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    hwnd, pid = user.GetForegroundWindow(), wintypes.DWORD()
    if not hwnd:
        return None
    user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    host, inner = pid.value, []
    try:
        if psutil.Process(host).name().lower() != "applicationframehost.exe":
            return host
    except psutil.Error:
        return host

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def child(h, _):
        user.GetWindowThreadProcessId(h, ctypes.byref(pid))
        if pid.value != host:
            inner.append(pid.value)
        return not inner
    user.EnumChildWindows.argtypes = [wintypes.HWND, type(child), wintypes.LPARAM]
    user.EnumChildWindows(hwnd, child, 0)
    return inner[0] if inner else host


class SleepManager:
    """Suspend les applications inactives gourmandes et les réveille dès qu'on revient dessus. Une application est endormie et
    réveillée en entier (tous les processus du même programme) : à moitié endormie, sa fenêtre resterait figée."""

    def __init__(self, settings, emit):
        self.settings, self.emit = settings, emit
        self.sleeping = {}          # pid -> {"name", "exe", "mem", "since", "born"}
        self.idle_since = {}
        self._cpu_prev = {}         # programme -> (temps CPU cumulé, horodatage, processus) : activité réelle entre deux mesures
        self.lock = threading.RLock()
        self.stop_evt, self.nudge = None, threading.Event()
        self.my_pid = os.getpid()
        self.file = data_dir("en_veille.json")

    def _foreground(self):
        """(processus, programme) de la fenêtre utilisée en ce moment."""
        pid = _window_pid()
        try:
            return pid, os.path.normcase(psutil.Process(pid).exe()) if pid else None
        except psutil.Error:
            return pid, None

    def candidates(self, measure=False):
        """Applications d'arrière-plan qui gardent beaucoup de mémoire : tous leurs processus sont comptés ensemble.
        measure : ajoute « cpu », leur activité depuis la mesure précédente (réservé à la mise en veille automatique)."""
        if psutil is None:
            return []
        fg, fg_exe = self._foreground()
        spared = PROTECTED_PROCS | {w.lower() for w in self.settings["sleep_whitelist"]}
        windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep if IS_WIN else None
        apps = {}
        for p in psutil.process_iter(["name", "exe", "memory_info"]):
            name, exe, mem = p.info["name"] or "", p.info["exe"], p.info["memory_info"]
            key = os.path.normcase(exe or "")
            if not exe or not mem or p.pid in (self.my_pid, fg) or key == fg_exe or name.lower() in spared or p.pid in self.sleeping:
                continue
            if windows and key.startswith(windows):
                continue
            apps.setdefault(key, {"name": name, "exe": exe, "procs": [], "mem": 0})
            apps[key]["procs"].append(p); apps[key]["mem"] += mem.rss
        out, now, seen = [], time.monotonic(), {}
        try:
            me = psutil.Process(self.my_pid).username()
        except psutil.Error:
            me = None
        for key, a in apps.items():
            if a["mem"] < HEAVY:
                continue
            busy, pids = 0, []
            for p in a.pop("procs"):
                try:
                    if me and p.username() != me:           # autre compte ou service : jamais touché
                        continue
                    busy += sum(p.cpu_times()[:2]) if measure else 0
                    pids.append(p.pid)
                except psutil.Error:
                    continue
            if not pids:
                continue
            a["pids"] = pids
            if measure:
                prev, seen[key] = self._cpu_prev.get(key), (busy, now, set(pids))
                # pas encore mesuré, ou un processus a disparu avec son temps cumulé : la mesure suivante sera la bonne
                a["cpu"] = (busy - prev[0]) / max(0.1, now - prev[1]) * 100 if prev and prev[2] <= seen[key][2] else None
            out.append(a)
        if measure:
            self._cpu_prev = seen
        return sorted(out, key=lambda a: -a["mem"])

    def sleep_app(self, app):
        """Endort une application. Renvoie le nombre de processus suspendus (0 : elle vient d'être utilisée ou fermée)."""
        n, exe = 0, os.path.normcase(app["exe"])
        with self.lock:
            if self._foreground()[1] == exe:
                return 0
            for pid in app["pids"]:
                try:
                    p = psutil.Process(pid)
                    if pid in self.sleeping or os.path.normcase(p.exe()) != exe:    # déjà endormi (il faudrait le réveiller
                        continue                                                    # deux fois), ou numéro repris par un autre
                    born = p.create_time()
                    p.suspend()
                except psutil.Error:
                    continue
                self.sleeping[pid] = {"name": app["name"], "exe": app["exe"], "since": time.time(), "born": born,
                                      "mem": app["mem"] / max(1, len(app["pids"]))}
                n += 1
            self._write()
        self.nudge.set()                # surveille la fenêtre utilisée dès maintenant
        return n

    def wake(self, name=None, exe=None):
        """Réveille une application, ou toutes."""
        with self.lock:
            for pid, i in list(self.sleeping.items()):
                if (name is None and exe is None or name and i["name"].lower() == name.lower()
                        or exe and os.path.normcase(i["exe"]) == os.path.normcase(exe)):
                    self._resume(pid, i["born"])
                    del self.sleeping[pid]
            self._write()

    @staticmethod
    def _resume(pid, born):
        try:
            p = psutil.Process(pid)
            if abs(p.create_time() - born) < 1:
                p.resume()
        except psutil.Error:
            pass

    def _write(self):
        """Liste des processus endormis : si Malryx est arrêté brutalement, il les réveillera à son prochain démarrage."""
        try:
            if self.sleeping:
                self.file.write_text(json.dumps({pid: i["born"] for pid, i in self.sleeping.items()}), encoding="ascii")
            else:
                self.file.unlink(missing_ok=True)
        except OSError:
            pass

    def recover(self):
        """Réveille les applications qu'un arrêt brutal de Malryx a laissées figées."""
        try:
            for pid, born in json.loads(self.file.read_text(encoding="ascii")).items():
                self._resume(int(pid), float(born))
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        self.file.unlink(missing_ok=True)

    def sleeping_apps(self):
        apps = {}
        for pid, i in list(self.sleeping.items()):
            a = apps.setdefault(i["name"], {"name": i["name"], "exe": i["exe"], "pids": [], "mem": 0, "since": i["since"]})
            a["pids"].append(pid); a["mem"] += i["mem"]
        return list(apps.values())

    def _wake_used(self):
        """L'utilisateur est revenu sur la fenêtre d'une application endormie."""
        pid, exe = self._foreground()
        for i in list(self.sleeping.values()):
            if exe == os.path.normcase(i["exe"]):
                self.wake(exe=i["exe"])
                self.emit("sleep_wake", i["name"])
                return
        with self.lock:
            for pid in [p for p in self.sleeping if not psutil.pid_exists(p)]:
                del self.sleeping[pid]

    def _auto(self):
        limit, now, idle = self.settings["sleep_minutes"] * 60, time.monotonic(), {}
        for app in self.candidates(measure=True):
            if app["cpu"] is None or app["cpu"] >= 0.5:
                continue
            key = os.path.normcase(app["exe"])
            since = idle[key] = self.idle_since.get(key, now)
            if now - since > limit and self.sleep_app(app):
                del idle[key]
                self.emit("sleep_auto", {"name": app["name"], "mem": app["mem"]})
        self.idle_since = idle

    def _loop(self, stop):
        last = -60
        while True:
            self.nudge.wait(1 if self.sleeping else 30)         # rien d'endormi : inutile de surveiller chaque seconde
            self.nudge.clear()
            if stop.is_set():
                return
            try:
                if self.sleeping:
                    self._wake_used()
                if not self.settings["sleep_auto"]:
                    self.idle_since = {}
                elif time.monotonic() - last >= 30:
                    last = time.monotonic()
                    self._auto()
            except Exception as e:          # une application qui se ferme au mauvais moment n'arrête pas la surveillance
                self.emit("log", f"Mode veille : {e}")

    def start(self):
        if psutil and self.stop_evt is None:
            self.recover()
            self.stop_evt = threading.Event()
            threading.Thread(target=self._loop, args=(self.stop_evt,), daemon=True, name="sleep-mode").start()

    def stop(self):
        if self.stop_evt:
            self.stop_evt.set(); self.nudge.set()
            self.stop_evt = None
        self.wake()   # ne jamais laisser une application gelée en quittant Malryx


# ---------------------------------------------------------------------------- mises à jour des logiciels
SECURITY_SENSITIVE = re.compile(        # au début d'un mot : « git » ne doit pas désigner « Digital… »
    r"(?<![a-z])(chrome|firefox|edge|brave|opera|java|jre|jdk|adobe|acrobat|reader|vlc|7-?zip|winrar|zoom|teams|skype|putty|"
    r"filezilla|notepad\+\+|python|node|git|openssl|teamviewer|anydesk|thunderbird|libreoffice|keepass)", re.I)
# codes de fin de winget (documentation officielle) dont l'explication aide l'utilisateur
WINGET = {0x8A150101: "ce logiciel est ouvert : fermez-le puis recommencez", 0x8A150103: "ce logiciel est ouvert : fermez-le puis recommencez",
          0x8A150102: "une autre installation est en cours : réessayez dans quelques minutes", 0x8A150105: "le disque est plein",
          0x8A150107: "pas de connexion Internet", 0x8A15010A: "redémarrez le PC puis recommencez", 0x8A15010C: "installation annulée",
          0x8A15010F: "refusé par les règles de votre organisation", 0x8A150011: "le fichier téléchargé n'est pas celui attendu : non installé",
          0x8A15002B: "aucune mise à jour applicable à ce PC", 0x8A150014: "logiciel introuvable dans winget"}
WINGET_REBOOT = (0x8A150109, 0x8A15010B)


def _winget():
    if not IS_WIN:
        return None
    from shutil import which
    w = which("winget")
    if w:
        return w
    p = Path(os.environ.get("LOCALAPPDATA", "")) / r"Microsoft\WindowsApps\winget.exe"
    return str(p) if p.exists() else None


def _parse_table(text):
    """Analyse le tableau de « winget upgrade » (colonnes repérées par leur position, quelle que soit la langue)."""
    lines = [l.rstrip() for l in text.replace("\r", "\n").split("\n")]
    for i, l in enumerate(lines):
        if re.fullmatch(r"-{20,}", l.strip()) and i > 0:
            header = lines[i - 1]
            starts = [m.start() for m in re.finditer(r"\S+", header)]
            if len(starts) < 4:
                continue
            rows = []
            for row in lines[i + 1:]:
                if not row.strip() or re.match(r"^\d+ ", row) and len(row) < len(header) // 2:
                    break
                cols = [row[s:e].strip() for s, e in zip(starts, starts[1:] + [None])]
                if len(cols) >= 4 and cols[1]:
                    rows.append(cols)
            return rows
    return []


def _run_winget(*args, timeout=180):
    r = subprocess.run([_winget(), *args, "--accept-source-agreements", "--disable-interactivity"], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, encoding="utf-8", errors="ignore", timeout=timeout, creationflags=NO_WINDOW)
    return r.returncode & 0xFFFFFFFF, r.stdout


def _full_ids(cut):
    """winget raccourcit les identifiants trop longs (« Microsoft.VisualStudio.2022.Bui… ») : la mise à jour échouait toujours.
    Son export donne les noms complets."""
    with tempfile.TemporaryDirectory(prefix="malryx_", ignore_cleanup_errors=True) as tmp:
        f = Path(tmp) / "logiciels.json"
        try:
            _run_winget("export", "-o", str(f))
            known = [p["PackageIdentifier"] for s in json.loads(f.read_text(encoding="utf-8-sig"))["Sources"] for p in s["Packages"]]
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return {}
    out = {}
    for short in cut:
        match = {k for k in known if k.lower().startswith(short.rstrip("…").lower())}
        if len(match) == 1:
            out[short] = match.pop()
    return out


def outdated_software():
    from . import netfetch
    if netfetch.OFFLINE:
        raise netfetch.OfflineError("mode hors ligne : la vérification des mises à jour nécessite Internet")
    if not _winget():
        return None  # winget absent
    try:
        _, text = _run_winget("upgrade", "--include-unknown")
    except subprocess.TimeoutExpired:
        raise RuntimeError("winget ne répond pas : réessayez dans quelques minutes") from None
    rows = [c for c in _parse_table(text) if c[3] and c[3].lower() not in ("unknown", "inconnu")]
    cut = [c[1] for c in rows if c[1].endswith("…")]
    full = _full_ids(cut) if cut else {}
    apps = []
    for name, pid, ver, avail, *_ in rows:
        pid = full.get(pid, pid)
        apps.append({"name": name, "id": None if pid.endswith("…") else pid, "version": ver, "available": avail,
                     "priority": "Sécurité" if SECURITY_SENSITIVE.search(f"{name} {pid}") else "Normale"})
    return sorted(apps, key=lambda a: (a["priority"] != "Sécurité", a["name"].lower()))


def update_software(app_id):
    """Renvoie (réussie, explication)."""
    from . import netfetch
    if netfetch.OFFLINE:
        return False, "mode hors ligne"
    if not _winget():
        return False, "winget introuvable (installez « App Installer » depuis le Microsoft Store)"
    if not app_id:
        return False, "nom trop long pour winget : mettez ce logiciel à jour depuis son propre menu"
    try:
        code, text = _run_winget("upgrade", "--id", app_id, "--exact", "--silent", "--accept-package-agreements", timeout=1800)
    except subprocess.TimeoutExpired:
        return False, "installation trop longue (30 min) : abandonnée"
    except OSError as e:
        return False, str(e)
    if code in WINGET_REBOOT:
        return True, "installée : redémarrez le PC pour terminer"
    return code == 0, WINGET.get(code) or (text.strip().splitlines() or [f"code {code:#x}"])[-1].strip()


# ---------------------------------------------------------------------------- santé
DISK_STATES = {"Healthy": "Bon", "0": "Bon", "Warning": "À surveiller", "1": "À surveiller", "Unhealthy": "Défaillant", "2": "Défaillant"}


def health():
    """État du disque (SMART via Windows Storage), espace, mémoire, processeur, batterie, durée d'allumage."""
    res = {"disks": [], "volumes": [], "alerts": []}
    if IS_WIN:
        res["disks"] = winsys._ps_json(
            "Get-PhysicalDisk | ForEach-Object { $r = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; "
            "[pscustomobject]@{Name=$_.FriendlyName; Media=[string]$_.MediaType; Health=[string]$_.HealthStatus; "
            "SizeGB=[math]::Round($_.Size/1GB); Temp=$r.Temperature; Wear=$r.Wear; ReadErr=$r.ReadErrorsUncorrected; "
            "WriteErr=$r.WriteErrorsUncorrected; Hours=$r.PowerOnHours} }", timeout=60)
    for d in res["disks"]:
        d["state"] = DISK_STATES.get(str(d.get("Health")), "Inconnu")       # clé USB, disque virtuel : Windows ne sait pas
        if d["state"] == "Défaillant":
            res["alerts"].append(("bad", f"Disque {d['Name']} : défaillant – sauvegardez vos données tout de suite"))
        elif d["state"] == "À surveiller":
            res["alerts"].append(("warn", f"Disque {d['Name']} : Windows y a détecté un problème – sauvegardez vos données"))
        if d.get("Temp") and d["Temp"] > (70 if d.get("Media") == "SSD" else 60):
            res["alerts"].append(("warn", f"Disque {d['Name']} : {d['Temp']} °C (trop chaud)"))
        if d.get("Wear") and d["Wear"] > 80:
            res["alerts"].append(("warn", f"SSD {d['Name']} : usure {d['Wear']} %"))
        if (d.get("ReadErr") or 0) + (d.get("WriteErr") or 0) > 0:      # les erreurs que le disque a corrigées sont normales
            res["alerts"].append(("warn", f"Disque {d['Name']} : données illisibles à certains endroits – sauvegardez vos données"))
    if psutil:
        for part in psutil.disk_partitions(all=False):
            if "cdrom" in part.opts or not part.fstype:
                continue
            try:
                u = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue
            res["volumes"].append({"mount": part.mountpoint, "total": u.total, "free": u.free, "percent": u.percent})
            if u.total > 5e9 and u.free / u.total < 0.10:
                res["alerts"].append(("bad" if u.free / u.total < 0.05 else "warn",
                                      f"Disque {part.mountpoint} presque plein ({u.free / 1e9:.1f} Go libres)"))
        vm = psutil.virtual_memory()
        res["ram"] = {"total": vm.total, "used": vm.used, "percent": vm.percent}
        if vm.percent > 90:
            res["alerts"].append(("warn", f"Mémoire vive utilisée à {vm.percent:.0f} % : fermez ou mettez en veille des applications"))
        res["cpu"] = psutil.cpu_percent(interval=0.5)
        res["cpu_count"] = psutil.cpu_count()
        bat = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
        if bat:
            res["battery"] = {"percent": bat.percent, "plugged": bat.power_plugged}
        up = (time.time() - psutil.boot_time()) / 86400
        res["uptime_days"] = round(up, 1)
        if up > 7:
            res["alerts"].append(("warn", f"PC allumé depuis {up:.0f} jours sans redémarrage : redémarrez pour appliquer les mises à jour"))
    return res
