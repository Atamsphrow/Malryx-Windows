"""Réglages persistants (JSON dans %LOCALAPPDATA%\\Malryx)."""
import json
import os
import threading
import time
from datetime import datetime

from .paths import data_dir

DEFAULTS = {
    "network_mode": "wifi",   # wifi = en ligne seulement en Wi-Fi · any = toute connexion · never = jamais
    "metered_saver": True,    # connexion limitée : pas de gros téléchargements
    "offline": True,          # état courant (calculé par network.NetworkMonitor, ne pas modifier à la main)
    "metered": False,         # état courant
    "realtime": True,
    "realtime_until": None,   # pause demandée par l'utilisateur : fin de la pause
    "ransomware": True,
    "exec_guard": True,
    "behavior_guard": True,
    "web_protection": False,
    "startup_guard": True,
    "explorer_menu": False,
    "schedule": {"enabled": True, "freq": "hebdomadaire", "day": 6, "time": "12:30", "type": "rapide", "last": None},
    "update_auto": True,
    "mirror_repo": "Atamsphrow/Malryx-Windows",   # miroir de signatures (GitHub Releases, tag « signatures »)
    "sleep_auto": False,
    "sleep_minutes": 15,
    "sleep_whitelist": [],
    "camera_monitor": True,
    "camera_allowed": [],
    "shred_passes": 1,
    "traces_cookies": False,
    "pcscan": {"last": None, "problems": 0},
    "app_update": {"last": None, "version": None, "told": None},      # nouvelle version de Malryx (voir appupdate.py)
    "auto_quarantine": True,
    "usb_monitor": True,
    "android_monitor": True,
    "usb_autoscan": True,
    "clamav": True,
    "use_vt": False,          # VirusTotal (en ligne) : ignoré en mode hors ligne
    "vt_key": "",
    "sensitivity": "normal",  # faible / normal / élevée
    "extra_dirs": [],
    "exclusions": [],
    "remember_clean": True,   # analyse rapide : ne pas relire les fichiers déjà vérifiés et inchangés (voir known.py)
    "start_with_windows": False,
    "minimize_to_tray": True,
    "notifications": True,
    "stats": {"scanned": 0, "threats": 0, "last_scan": None, "last_scan_type": None, "last_update": None},
}
THRESHOLDS = {"faible": 60, "normal": 40, "élevée": 25}
SENSITIVITY = {"faible": "faible", "normal": "normale", "élevée": "élevée"}      # valeur enregistrée → texte affiché


def norm(path):
    """Même écriture pour un même chemin : C:/Dossier/ et c:\\dossier (les boîtes de dialogue de Qt renvoient des « / »)."""
    return os.path.normcase(os.path.normpath(str(path)))


def when(text):
    """Date enregistrée, ou None si elle manque ou est illisible."""
    try:
        return datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None


def clock(text):
    """« 12:30 » → (12, 30)."""
    try:
        t = datetime.strptime(text, "%H:%M")
        return t.hour, t.minute
    except (TypeError, ValueError):
        return 12, 30


def _compatible(value, default):
    """Une valeur abîmée (fichier modifié à la main, ancienne version) est ignorée au lieu de faire planter Malryx."""
    if default is None:
        return True
    if isinstance(default, bool) or isinstance(value, bool):
        return isinstance(value, bool) and isinstance(default, bool)
    if isinstance(default, (int, float)):
        return isinstance(value, (int, float))
    return isinstance(value, type(default))


class Settings:
    def __init__(self):
        self.path = data_dir("settings.json")
        self._lock = threading.Lock()
        self.data = json.loads(json.dumps(DEFAULTS))
        self._allowed = (None, frozenset(), ())
        if self.path.exists():
            try:
                saved = json.loads(self.path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                saved = None
            for k, v in (saved.items() if isinstance(saved, dict) else ()):
                if k in DEFAULTS and not _compatible(v, DEFAULTS[k]):
                    continue
                if isinstance(DEFAULTS.get(k), dict):
                    self.data[k].update({a: b for a, b in v.items() if _compatible(b, DEFAULTS[k].get(a))})
                else:
                    self.data[k] = v

    def __getitem__(self, k):
        return self.data[k]

    def __setitem__(self, k, v):
        self.data[k] = v
        self.save()

    def get(self, k, default=None):
        return self.data.get(k, default)

    def bump(self, key, n=1):
        with self._lock:
            self.data["stats"][key] = self.data["stats"].get(key, 0) + n
        self.save()

    def save(self):
        with self._lock:
            tmp = self.path.with_suffix(".tmp")
            for i in range(5):
                try:
                    tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
                    tmp.replace(self.path)
                    return
                except PermissionError:      # fichier lu un court instant par l'indexation de Windows ou un antivirus
                    if i == 4:
                        raise
                    time.sleep(0.05 * (i + 1))

    # ---------- liste autorisée ----------
    def is_excluded(self, path):
        """`path` est-il dans la liste autorisée ? Un dossier autorise tout son contenu, mais pas un voisin au nom proche."""
        key = tuple(self.data["exclusions"])
        if not key:
            return False
        if self._allowed[0] != key:
            full = [norm(e) for e in key if e]
            self._allowed = (key, frozenset(full), tuple(e.rstrip(os.sep) + os.sep for e in full))
        p = norm(path)
        return p in self._allowed[1] or p.startswith(self._allowed[2])

    def allow(self, paths):
        """Ajoute des chemins à la liste autorisée (sans doublon). Renvoie ceux qui n'y étaient pas."""
        new = [str(p) for p in dict.fromkeys(map(str, paths)) if p and not self.is_excluded(p)]
        if new:
            self["exclusions"] = self.data["exclusions"] + new
        return new

    def disallow(self, paths):
        gone = {norm(p) for p in paths}
        self["exclusions"] = [e for e in self.data["exclusions"] if norm(e) not in gone]

    @property
    def threshold(self):
        return THRESHOLDS.get(self.data["sensitivity"], 40)
