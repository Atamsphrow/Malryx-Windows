"""Bouclier anti-ransomware.

Deux détecteurs complémentaires :
1. Fichiers-appâts (canaris) cachés dans Documents, Bureau, Images, Téléchargements. Un appât réécrit ou renommé est un
   chiffrement en cours.
2. Comportement : plusieurs documents deviennent illisibles en quelques secondes. Un document compte s'il a perdu son
   format (un .docx ou un .jpg dont le début n'est plus que du bruit) ou s'il est renommé avec une extension inconnue
   (photo.jpg → photo.jpg.locked). Copier, décompresser, télécharger ou retoucher des photos ne déclenche donc rien.

En cas d'alerte, le programme qui écrit le plus est SUSPENDU (pas tué) ; si les dégâts continuent, ce n'était pas lui : il
est relancé et le suivant est suspendu. L'utilisateur choisit ensuite : arrêter + quarantaine, ou reprendre.
"""
import os
import threading
import time
from collections import deque

from . import winsys
from .engine import entropy
from .paths import IS_WIN, is_own_executable

try:
    import psutil
except ImportError:
    psutil = None

CANARY_NAMES = ["!_Malryx_Factures_2024.docx", "~Malryx_Releve_bancaire.xlsx", "zz_Malryx_photos.jpg"]
# début normal d'un document : s'il n'y est plus et que le contenu n'est que du bruit, le fichier a été chiffré
_ZIP, _OLE = (b"PK",), (b"\xd0\xcf\x11\xe0",)
HEADERS = {".docx": _ZIP + _OLE, ".xlsx": _ZIP + _OLE, ".pptx": _ZIP + _OLE, ".odt": _ZIP, ".ods": _ZIP, ".odp": _ZIP, ".zip": _ZIP,
           ".doc": _OLE + _ZIP + (b"{\\rtf",), ".xls": _OLE + _ZIP, ".ppt": _OLE + _ZIP, ".pdf": (b"%PDF",), ".rar": (b"Rar!",),
           ".7z": (b"7z",), ".jpg": (b"\xff\xd8", b"\x89PNG", b"RIFF"), ".jpeg": (b"\xff\xd8", b"\x89PNG", b"RIFF"),
           ".png": (b"\x89PNG", b"\xff\xd8", b"RIFF"), ".gif": (b"GIF8",), ".bmp": (b"BM",), ".psd": (b"8BPS",),
           ".txt": (), ".csv": (), ".md": (), ".html": (), ".xml": (), ".json": (), ".rtf": (b"{\\rtf",), ".svg": (), ".py": ()}
DOCUMENTS = set(HEADERS) | {
    ".mp3", ".mp4", ".m4a", ".m4v", ".mov", ".avi", ".mkv", ".webm", ".wmv", ".flv", ".wav", ".flac", ".ogg", ".opus", ".wma", ".heic",
    ".webp", ".avif", ".tif", ".tiff", ".raw", ".cr2", ".cr3", ".nef", ".arw", ".dng", ".pst", ".ost", ".kdbx", ".accdb", ".mdb",
    ".sql", ".db", ".sqlite", ".dwg", ".ai", ".indd", ".eml", ".msg", ".one", ".epub", ".cbz", ".cbr", ".iso", ".vhdx", ".exe", ".msi"}
# ajoutées par des logiciels ordinaires en enregistrant ou en téléchargeant
HARMLESS = {".tmp", ".bak", ".old", ".orig", ".part", ".partial", ".crdownload", ".download", ".lnk", ".ini", ".log", ".sav", ".swp",
            ".lock", ".gz", ".xz", ".bz2", ".zst", ".tar", ".sha256", ".md5", ".asc", ".sig", ".url", ".torrent", ".aria2"}
# programmes de Windows qui écrivent beaucoup : reconnus à leur emplacement, un malware peut porter le même nom
SYSTEM_NAMES = {"system", "registry", "memcompression", "secure system"}
WINDOW, LIMIT = 15, 8           # secondes ; points nécessaires pour donner l'alerte

_ours, _ours_lock = {}, threading.Lock()


def ours(*paths):
    """Fichiers que Malryx lui-même réécrit (destruction sécurisée) : ignorés pendant 10 secondes."""
    now = time.time()
    with _ours_lock:
        if len(_ours) > 2000:
            for k in [k for k, t in _ours.items() if t < now]:
                del _ours[k]
        for p in paths:
            _ours[os.path.normcase(str(p))] = now + 10


def _is_ours(path):
    with _ours_lock:
        return _ours.get(os.path.normcase(path), 0) > time.time()


def _attributes(path, value):
    if IS_WIN:
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), value)


def _ext(path):
    return os.path.splitext(path)[1].lower()


def _noise(path):
    """Début du fichier s'il n'est que du bruit (chiffré ou compressé) ; None sinon. Les ransomwares rapides ne chiffrent que
    les premiers Ko, c'est donc là qu'il faut regarder."""
    try:
        if winsys.cloud_only(os.stat(path)):        # OneDrive : le lire obligerait Windows à le télécharger
            return None
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    return head if len(head) >= 1024 and entropy(head) > 8 - 330 / len(head) else None


def damage(kind, path, dest=None):
    """Points donnés à un événement du disque : 0 = normal, 1 = document rendu illisible."""
    target = dest or path
    was, now = _ext(path), _ext(target)
    if dest and was in DOCUMENTS and now not in DOCUMENTS and now not in HARMLESS and now:
        head = _noise(dest)
        return int(dest.lower().startswith(path.lower() + ".") or head is not None and not head.startswith(HEADERS.get(was) or ()))
    if now in HEADERS:
        head = _noise(target)
        return int(head is not None and not head.startswith(HEADERS[now] or (b"\x1f\x8b",)))
    if now and now not in DOCUMENTS and now not in HARMLESS and _ext(os.path.splitext(target)[0]) in DOCUMENTS:
        return int(_noise(target) is not None)          # nouveau fichier photo.jpg.locked
    return 0


class RansomwareShield:
    CONTENT = b"Malryx canary - ne pas supprimer. " * 120

    def __init__(self, settings, emit):
        self.settings, self.emit = settings, emit
        self.canaries = set()
        self.hits = deque()             # (instant, points, fichier) des événements suspects récents
        self.lock = threading.Lock()
        self.last_alert = 0
        self.suspended = {}
        self.armed_at = 0
        self.roots = ()

    # ---------- fichiers-appâts ----------
    def _intact(self, path):
        try:
            with open(path, "rb") as f:
                return f.read().endswith(self.CONTENT)
        except OSError:
            return False

    def deploy(self):
        self.armed_at = time.time() + 5  # ignore les événements dus à notre propre écriture
        dirs, canaries = winsys.user_dirs(), set()
        for d in dirs:
            for name in CANARY_NAMES:
                p = d / name
                try:
                    if not self._intact(p):
                        _attributes(p, 0x80)            # un fichier caché ne peut pas être réécrit tel quel
                        head = b"PK\x03\x04" if name.endswith(("docx", "xlsx")) else b"\xff\xd8\xff\xe0"
                        p.write_bytes(head + self.CONTENT)
                        _attributes(p, 0x2 | 0x4)       # caché + système
                    canaries.add(os.path.normcase(str(p)))
                except OSError:
                    continue
        self.canaries = canaries
        self.roots = tuple(os.path.normcase(str(d)).rstrip(os.sep) + os.sep for d in dirs)
        return len(canaries)

    def remove(self):
        canaries, self.canaries = self.canaries, set()
        for c in canaries:
            try:
                _attributes(c, 0x80)
                os.remove(c)
            except OSError:
                pass

    # ---------- événements disque ----------
    def on_event(self, kind, path, dest=None):
        if not self.settings["ransomware"] or time.time() < self.armed_at:
            return
        key = os.path.normcase(path)
        if not key.startswith(self.roots) and not (dest and os.path.normcase(dest).startswith(self.roots)) or _is_ours(path):
            return
        if key in self.canaries:
            points = self._canary(kind, path, dest)
        else:
            points = damage(kind, path, dest) if kind != "deleted" else 0
        if not points:
            return
        now, target = time.time(), os.path.normcase(dest or path)
        with self.lock:
            while self.hits and now - self.hits[0][0] > WINDOW:
                self.hits.popleft()
            if any(f == target for _, _, f in self.hits):       # un même fichier ne compte qu'une fois
                return
            self.hits.append((now, points, target))
            total, n = sum(p for _, p, _ in self.hits), len(self.hits)
        if total >= LIMIT:
            self._alert(f"fichier-appât attaqué : {os.path.basename(path)}" if points >= LIMIT else
                        f"{n} documents rendus illisibles en moins de {WINDOW} s")

    def _canary(self, kind, path, dest):
        """Appât réécrit ou renommé : chiffrement certain. Seulement supprimé ou déplacé : un nettoyage peut en être la
        cause ; il compte pour moitié et doit être confirmé par d'autres fichiers abîmés."""
        if kind in ("created", "modified"):
            return 0 if not os.path.exists(path) or self._intact(path) else LIMIT
        if kind == "moved" and not (_ext(dest) == _ext(path) and self._intact(dest)):
            return LIMIT
        threading.Timer(WINDOW, self._put_back, args=(path,)).start()
        return LIMIT // 2

    def _put_back(self, path):
        if self.settings["ransomware"] and os.path.normcase(path) in self.canaries and not os.path.exists(path) \
                and os.path.isdir(os.path.dirname(path)):
            self.deploy()

    # ---------- réaction ----------
    def _innocent(self, exe, name):
        from .execguard import SHELLS, trusted_location
        name = (name or "").lower()
        if name in SYSTEM_NAMES or not exe:
            return True
        windows = os.path.normcase(os.environ.get("SystemRoot") or r"C:\Windows") + os.sep
        return is_own_executable(exe) or self.settings.is_excluded(exe) or \
            os.path.normcase(exe).startswith(windows) and trusted_location(exe) and name not in SHELLS

    def top_writers(self, n=5, seconds=1.0):
        """Programmes qui écrivent le plus en ce moment. Ceux installés dans Program Files passent après les autres : un
        ransomware s'exécute presque toujours depuis Téléchargements, Temp ou AppData."""
        if psutil is None:
            return []
        from .execguard import trusted_location
        before = {}
        for p in psutil.process_iter():
            try:
                before[p.pid] = p.io_counters().write_bytes
            except (psutil.Error, AttributeError, OSError):
                continue
        time.sleep(seconds)
        try:        # clamd, freshclam, adb… lancés par Malryx : ils écrivent beaucoup, ce ne sont jamais des coupables
            own = {os.getpid()} | {c.pid for c in psutil.Process().children(recursive=True)}
        except psutil.Error:
            own = {os.getpid()}
        out = []
        for p in psutil.process_iter(["name", "exe"]):
            if p.pid not in before or p.pid in own or p.pid in self.suspended:
                continue
            try:
                written = p.io_counters().write_bytes - before[p.pid]
            except (psutil.Error, AttributeError, OSError):
                continue
            if written > 0 and not self._innocent(p.info["exe"], p.info["name"]):
                out.append((not trusted_location(p.info["exe"]), written, p.pid, p.info["name"], p.info["exe"]))
        return [x[1:] for x in sorted(out, key=lambda x: x[:3], reverse=True)[:n]]

    def _alert(self, reason):
        now = time.time()
        if now - self.last_alert < 20:
            return
        self.last_alert = now
        threading.Thread(target=self._respond, args=(reason,), daemon=True, name="ransomware").start()

    def _still_going(self, since, seconds=2.5):
        end = time.time() + seconds
        while time.time() < end:
            time.sleep(0.1)
            with self.lock:
                if any(t > since + 0.3 for t, _, _ in self.hits):
                    return True
        return False

    def _respond(self, reason):
        culprits, suspended = self.top_writers(), []
        for written, pid, name, exe in culprits[:3]:
            try:
                psutil.Process(pid).suspend()
            except (psutil.Error, OSError):
                continue
            self.suspended[pid] = exe
            suspended = [{"pid": pid, "name": name, "exe": exe, "written_mb": round(written / 1e6, 1)}]
            if not self._still_going(time.time()):
                break
            self.resume(pid)            # les dégâts continuent sans lui : ce n'était pas le coupable
            suspended = []
        self.last_alert = time.time()
        self.emit("ransomware", {"reason": reason, "suspended": suspended,
                                 "candidates": [{"pid": p, "name": n, "exe": e} for _, p, n, e in culprits]})
        with self.lock:
            self.hits.clear()
        self.deploy()

    def resume(self, pid):
        try:
            psutil.Process(pid).resume()
        except (psutil.Error, OSError):
            pass
        self.suspended.pop(pid, None)

    def terminate(self, pid):
        """Arrête le programme (et ses autres instances) et attend sa fin, pour que son .exe puisse être déplacé."""
        winsys.kill_pid(pid)
        exe = self.suspended.pop(pid, None)
        if exe:
            winsys.kill_process(exe)
        return exe
