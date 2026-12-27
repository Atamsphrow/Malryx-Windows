"""Protection en temps réel : dossiers sensibles, clés USB et autres disques, téléphones Android, démarrage.

Tous les événements passent par `emit(kind, data)` :
  log, threat, suspect, usb, android_device, android_app, startup, state
"""
import os
import subprocess
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path

from . import quarantine, winsys
from .engine import ERROR, MALWARE, PROGRAM_EXT, SUSPECT, is_interesting, is_noisy, is_personal
from .paths import in_own_dir

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # pragma: no cover
    Observer = None
    FileSystemEventHandler = object

def _observer():
    """Sous Windows, les simples lectures ne sont pas demandées : sur un petit disque, chaque fichier ouvert par n'importe quel
    programme était annoncé comme modifié."""
    try:
        from watchdog.observers import winapi as w
        return Observer(notify_filter=w.FILE_NOTIFY_CHANGE_FILE_NAME | w.FILE_NOTIFY_CHANGE_DIR_NAME | w.FILE_NOTIFY_CHANGE_SIZE |
                        w.FILE_NOTIFY_CHANGE_LAST_WRITE | w.FILE_NOTIFY_CHANGE_CREATION)
    except (ImportError, AttributeError, TypeError):            # autre système
        return Observer()


# téléchargements en cours : analysés à la fin, quand le navigateur leur donne leur vrai nom
UNFINISHED = (".crdownload", ".part", ".partial", ".download", ".opdownload")
DRIVE_NAMES = {winsys.REMOVABLE: "Clé USB", winsys.CDROM: "Image disque ou CD"}


class Pending:
    """Fichiers à analyser. Un fichier attend que son écriture soit calmée (0,6 s sans nouvelle modification), puis n'est
    analysé qu'une fois, même si Windows a signalé dix modifications. Écrit en continu, il est analysé toutes les 10 s."""
    CALM, LONG = 0.6, 10

    def __init__(self):
        self.files, self.retries, self.tries = OrderedDict(), {}, {}
        self.busy, self.cond = set(), threading.Condition()

    def put(self, path):
        key, now = os.path.normcase(path), time.monotonic()
        with self.cond:
            old = self.files.get(key)
            if old and now - old[1] > self.LONG:        # il attend depuis trop longtemps : on ne le repousse plus
                return
            self.files[key] = (path, old[1] if old else now, now)
            self.files.move_to_end(key)

    def retry(self, path, delay=2, limit=5):
        """Fichier verrouillé par le programme qui l'écrit encore : nouvel essai un peu plus tard."""
        key = os.path.normcase(path)
        with self.cond:
            n = self.tries.pop(key, 0) + 1
            if n <= limit:
                self.tries[key] = n
                self.retries[key] = (path, time.monotonic() + delay * n)

    def get(self, timeout=0.5):
        """Prochain fichier prêt, ou None. Appeler done() ensuite."""
        end = time.monotonic() + timeout
        with self.cond:
            while True:
                now = time.monotonic()
                wait = end - now
                for key, (path, due) in self.retries.items():
                    if due <= now and key not in self.busy:
                        del self.retries[key]
                        self.busy.add(key)
                        return path
                for key, (path, _, last) in self.files.items():     # du plus ancien au plus récent
                    if last + self.CALM > now:
                        wait = min(wait, last + self.CALM - now)
                        break
                    if key not in self.busy:
                        del self.files[key]
                        self.busy.add(key)
                        return path
                if now >= end:
                    return None
                self.cond.wait(max(wait, 0.01))

    def done(self, path):
        with self.cond:
            self.busy.discard(os.path.normcase(path))
            self.cond.notify()


class _Handler(FileSystemEventHandler):
    def __init__(self, put, hook=None, lost=lambda root: None):
        self.put, self.hook, self.lost = put, hook, lost

    def _h(self, kind, path, dest=None):
        if self.hook:
            try:
                self.hook(kind, path, dest)
            except Exception:
                pass

    def on_created(self, e):
        if not e.is_directory:
            self.put(e.src_path)
            self._h("created", e.src_path)

    def on_modified(self, e):
        if not e.is_directory:
            self.put(e.src_path)
            self._h("modified", e.src_path)

    # un programme qui remet l'ancienne date du fichier après l'avoir modifié (des ransomwares le font) est annoncé ainsi
    on_attrib = on_modified

    def on_events_lost(self, e):
        self.lost(e.src_path)

    def on_moved(self, e):
        if not e.is_directory:
            self.put(e.dest_path)
            self._h("moved", e.src_path, e.dest_path)

    def on_deleted(self, e):
        if not e.is_directory:
            self._h("deleted", e.src_path)


def _dir_id(path):
    """Un autre dossier peut avoir pris la place (et le nom) de celui qui était surveillé."""
    try:
        st = os.stat(path)
        return st.st_dev, st.st_ino
    except OSError:
        return None


def _deaf(emitter):
    """Sous Windows, le fil qui écoute un dossier peut s'être arrêté (disque retiré) sans que la surveillance le dise."""
    reader = getattr(emitter, "_reader", None)
    thread = getattr(reader, "_reader_thread", None)
    return thread is not None and not thread.is_alive()


class RealTimeProtection:
    def __init__(self, engine, settings, emit, android=None, ransomware=None):
        self.engine, self.settings, self.emit, self.android = engine, settings, emit, android
        self.ransomware = ransomware
        self.startup_state = None
        self.q = Pending()
        self.observer = None
        self.watched = {}
        self.disks = {}             # autres disques présents : {racine : type}
        self.known_pkgs = {}
        self.known_devices = set()
        self.stop_evt = threading.Event()
        self.running = False
        self.files_checked = 0
        self.lost = {}              # dossiers dont des changements n'ont pas été signalés : {racine : depuis quand}
        self._dirs, self._ids, self._said = threading.RLock(), {}, set()
        self._failed = set()
        self._first_disks = None
        self._adb_on = False

    # ---------- surveillance des dossiers ----------
    def target_dirs(self):
        return winsys.unique_dirs(winsys.risky_dirs() + [Path(d) for d in self.settings["extra_dirs"] if Path(d).is_dir()])

    def _watch(self, d, label=""):
        key = os.path.normcase(str(d))
        with self._dirs:
            if key in self.watched or not Path(d).exists():
                return
            try:
                hook = self.ransomware.on_event if self.ransomware else None
                self._ids[key] = _dir_id(d)
                self.watched[key] = self.observer.schedule(_Handler(self.q.put, hook, self._note_lost), str(d), recursive=True)
                text = f"Surveillance : {d} {label}".strip()
            except (OSError, RuntimeError) as e:            # un dossier refusé n'empêche pas de surveiller les autres
                text = f"Impossible de surveiller {d} : {e}"
            if text not in self._said:
                self._said.add(text)
                self.emit("log", text)

    def _unwatch(self, key):
        with self._dirs:
            w = self.watched.pop(key, None)
            if w:
                try:
                    self.observer.unschedule(w)
                except (KeyError, RuntimeError):
                    pass

    def refresh_dirs(self):
        """Dossiers ajoutés ou retirés dans les réglages."""
        if not self.running:
            return
        wanted = {os.path.normcase(str(d)): d for d in self.target_dirs()}
        with self._dirs:
            for key in [k for k in self.watched if k not in wanted and Path(k) not in self.disks]:
                self._unwatch(key)
            for d in wanted.values():
                self._watch(d)

    def _renew(self, stop):
        """Un dossier déplacé ou supprimé puis recréé, ou apparu depuis le démarrage (OneDrive…), n'était plus surveillé."""
        with self._dirs:
            alive = {e.watch for e in self.observer.emitters if e.is_alive() and not _deaf(e)}
            for key in [k for k, w in self.watched.items() if w not in alive or _dir_id(k) != self._ids[k]]:
                self._unwatch(key)
            self.refresh_dirs()
            for d, kind in list(self.disks.items()):
                if kind != winsys.CDROM:
                    self._watch(d)

    def _note_lost(self, root):
        self.lost.setdefault(root, time.time() - 600)

    def _catch_up(self, stop):
        """Des milliers de fichiers d'un coup (archive, installation) : Windows jette les notifications en trop, et un virus
        passait inaperçu. Les fichiers récents du dossier sont alors retrouvés en le parcourant."""
        while self.lost and not stop.is_set():
            root, since = self.lost.popitem()
            for here, dirs, files in winsys.walk([root], stop.is_set):
                if in_own_dir(here):
                    dirs.clear()
                    continue
                for f in files:
                    try:
                        st = f.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if max(st.st_mtime, st.st_ctime) >= since:
                        self.q.put(f.path)

    # ---------- traitement ----------
    def _wanted(self, path):
        low = os.path.normcase(path).lower()
        if low.endswith(UNFINISHED) or os.path.basename(low).startswith("~$") or f"{os.sep}$recycle.bin{os.sep}" in low \
                or in_own_dir(path) or self.engine.is_excluded(path):
            return False
        if is_personal(low) or low[:3] in self._usb_keys() \
                or any(low.startswith(os.path.normcase(e).lower().rstrip(os.sep) + os.sep) for e in self.settings["extra_dirs"]):
            return not low.endswith(".tmp") or is_interesting(path)
        # AppData, ProgramData, Temp, gros disques : seulement ce qui peut contenir du code ; caches : seulement les programmes
        return os.path.splitext(low)[1] in PROGRAM_EXT if is_noisy(low) else is_interesting(path)

    def _handle(self, path):
        if not self._wanted(path) or not os.path.isfile(path):
            return
        res = self.engine.scan_file(path)
        self.files_checked += 1
        self.settings.data["stats"]["scanned"] += 1
        if res["verdict"] == MALWARE:
            self._neutralize(res)
            self.emit("threat", res)
        elif res["verdict"] == SUSPECT:
            res["action"] = "signalé"
            self.emit("suspect", res)
        elif res["verdict"] == ERROR:
            self.q.retry(path)

    def _neutralize(self, res):
        """Arrête et isole un fichier malveillant. res["treated"] : la menace est-elle écartée ?"""
        res["action"], res["treated"] = "détecté : à traiter", False
        if self.settings["auto_quarantine"]:
            try:
                quarantine.check(res["path"])           # avant d'arrêter quoi que ce soit
                killed = winsys.kill_process(res["path"])
                quarantine.quarantine(res["path"], res)
                res["action"], res["treated"] = "mis en quarantaine" + (f", {killed} processus arrêté(s)" if killed else ""), True
            except FileNotFoundError:
                res["action"], res["treated"] = "déjà supprimé", True
            except (OSError, ValueError) as e:
                res["action"] = f"quarantaine impossible ({quarantine.explain(e)})"

    def _usb_keys(self):
        return {str(r).lower() for r, kind in self.disks.items() if kind == winsys.REMOVABLE}

    def _worker(self, stop):
        while not stop.is_set():
            path = self.q.get()
            if path is None:
                continue
            try:
                self._handle(path)
            except Exception as e:
                self.emit("log", f"Erreur sur {path} : {e}")
            finally:
                self.q.done(path)

    def _scan_tree(self, root, kind, stop):
        """Contenu d'un disque qui vient d'être branché. À part, pour ne pas retarder l'analyse des nouveaux fichiers.
        Clé USB : tout est analysé ; gros disque ou image : ce qui peut contenir du code."""
        for here, dirs, files in winsys.walk([root], stop.is_set):
            if here == str(root):           # ancien disque système : Windows lui-même n'est pas relu
                dirs[:] = [d for d in dirs if d.name.lower() not in ("$recycle.bin", "system volume information", "windows", "windows.old")]
            for f in files:
                if stop.is_set() or Path(root) not in self.disks:
                    return
                try:
                    if kind == winsys.REMOVABLE or is_interesting(f):
                        self._handle(f.path)
                except Exception as e:
                    self.emit("log", f"Erreur sur {f.path} : {e}")

    # ---------- appareils ----------
    def _every(self, seconds, step, stop):
        """Répète une étape dans son propre fil : une panne ou une lenteur de l'une n'arrête pas les autres."""
        while not stop.is_set():
            try:
                step(stop)
                self._failed.discard(step.__name__)
            except Exception as e:
                if step.__name__ not in self._failed:           # une seule fois, pas toutes les 5 secondes
                    self._failed.add(step.__name__)
                    self.emit("log", f"[ERREUR] {step.__name__.strip('_')} : {type(e).__name__}: {e}")
            stop.wait(seconds)

    def _poll_disks(self, stop):
        """Clés USB, disques externes et images ISO : seul un disque branché après le démarrage de Malryx est signalé,
        sauf une clé USB, toujours vérifiée."""
        now = winsys.drives()
        if self._first_disks is None:
            self._first_disks = {d for d, kind in now.items() if kind != winsys.REMOVABLE}
        self._first_disks &= set(now)
        current = {d: kind for d, kind in now.items() if d not in self._first_disks} if self.settings["usb_monitor"] else {}
        for d in [d for d in self.disks if d not in current]:
            kind = self.disks.pop(d)
            self._unwatch(os.path.normcase(str(d)))
            if d not in now:
                self.emit("usb", {"drive": str(d), "event": "retiré", "what": DRIVE_NAMES.get(kind, "Disque externe")})
        for d, kind in current.items():
            if d in self.disks:
                continue
            self.disks[d] = kind
            if kind != winsys.CDROM:
                self._watch(d, f"({DRIVE_NAMES.get(kind, 'disque externe').lower()})")
            self.emit("usb", {"drive": str(d), "event": "connecté", "what": DRIVE_NAMES.get(kind, "Disque externe")})
            if self.settings["usb_autoscan"]:
                threading.Thread(target=self._scan_tree, args=(d, kind, stop), daemon=True, name="rt-disk").start()

    def _poll_android(self, stop):
        if not self.android or not self.settings["android_monitor"]:
            return
        devs = []
        if winsys.adb_plugged() is not False:
            self._adb_on = True
            devs = [d for d in self.android.devices() if d["state"] == "device"]
        elif self._adb_on:          # téléphone débranché : adb ne reste pas en mémoire pour rien
            self._adb_on = False
            self.android.kill_server()
        serials = {d["serial"] for d in devs}
        for gone in self.known_devices - serials:
            self.emit("android_device", {"serial": gone, "event": "déconnecté"})
            self.known_pkgs.pop(gone, None)
        self.known_devices = serials
        for dev in devs:
            s = dev["serial"]
            try:
                pkgs = {p["name"]: p for p in self.android.packages(s)}
            except Exception:           # téléphone verrouillé ou débranché : nouvel essai au prochain passage
                continue
            seen = self.known_pkgs.get(s)
            if seen is None:
                seen = self.known_pkgs[s] = set()
                self.emit("android_device", {**dev, "event": "connecté", "apps": len(pkgs)})
            else:
                for n in pkgs.keys() - seen:
                    self.emit("log", f"Nouvelle application sur {dev['model']} : {n}")
            seen &= pkgs.keys()                 # désinstallée puis réinstallée : analysée à nouveau
            new = [p for n, p in pkgs.items() if n not in seen]
            if new:
                self._scan_apps(dev, new, seen, stop)

    def _scan_apps(self, dev, apps, seen, stop):
        from .android import scan_app
        acc = self.android.accessibility_services(dev["serial"])
        with tempfile.TemporaryDirectory(prefix="malryx_", ignore_cleanup_errors=True) as tmp:
            for p in apps:
                if stop.is_set():
                    return
                try:
                    r = scan_app(self.android, self.engine, dev["serial"], p, tmp, acc)
                except (OSError, subprocess.SubprocessError):   # application illisible : passer à la suivante
                    seen.add(p["name"])
                    self.emit("log", f"Android : {p['name']} n'a pas pu être analysée")
                    continue
                seen.add(p["name"])             # après l'analyse : interrompue, elle reprendra ici
                r["model"] = dev["model"]
                if r["verdict"] in (MALWARE, SUSPECT):
                    self.emit("android_app", r)

    def _poll_startup(self, stop):
        """Protection du démarrage : tout programme ajouté ou remplacé au démarrage est analysé."""
        if not self.settings["startup_guard"]:
            self.startup_state = None           # réactivée plus tard : repart de l'état du moment
            return
        snap = winsys.startup_snapshot()
        before, self.startup_state = self.startup_state, snap
        for key, item in snap.items():
            if before is None or key in before or in_own_dir(item.get("exe") or "") or self.engine.is_excluded(item.get("exe") or ""):
                continue
            res = (self.engine.scan_file(item["exe"]) if item.get("exe") and os.path.isfile(item["exe"])
                   else {"verdict": SUSPECT, "reasons": ["programme de démarrage introuvable"], "path": item["command"],
                         "sha256": None, "threat": "Démarrage"})
            res["reasons"].append(f"ajouté ou modifié au démarrage ({item['source']} : {item['name']})")
            res["action"] = "signalé"
            if res["verdict"] == MALWARE:
                removed = ""
                if self.settings["auto_quarantine"] and item["kind"] != "folder":       # dossier Démarrage : l'isoler suffit
                    try:
                        winsys.set_startup_item(item, False)
                        winsys.mark_blocked(item)
                        removed = "retiré du démarrage, "
                    except Exception as e:
                        removed = f"non retiré du démarrage ({e}), "
                self._neutralize(res)
                res["action"] = removed + res["action"]
            res["startup_item"] = item
            self.emit("startup", res)

    # ---------- cycle de vie ----------
    def start(self):
        if self.running:
            return True
        if Observer is None:
            self.emit("log", "Module watchdog absent : protection en temps réel indisponible")
            return False
        stop = self.stop_evt = threading.Event()        # un par démarrage : les fils d'une session précédente finissent seuls
        self.q, self.watched, self.disks, self._first_disks, self.startup_state = Pending(), {}, {}, None, None
        self.lost, self._ids, self._said = {}, {}, set()
        self.observer = _observer()
        self.observer.start()               # avant d'ajouter les dossiers : un dossier refusé ne bloque pas tout
        for d in self.target_dirs():
            self._watch(d)
        if self.ransomware and self.settings["ransomware"]:
            n = self.ransomware.deploy()
            self.emit("log", f"Anti-ransomware : {n} fichiers-appâts déployés")
        for i in range(2):          # deux fils : un gros fichier ne fait pas attendre les suivants
            threading.Thread(target=self._worker, args=(stop,), daemon=True, name=f"rt-worker-{i + 1}").start()
        self.running = True
        for seconds, step in ((3, self._catch_up), (5, self._poll_disks), (10, self._poll_startup), (15, self._poll_android),
                              (60, self._renew)):
            threading.Thread(target=self._every, args=(seconds, step, stop), daemon=True, name=f"rt{step.__name__}").start()
        self.emit("state", True)
        return True

    def stop(self):
        if not self.running:
            return
        self.stop_evt.set()
        try:
            self.observer.stop()
            self.observer.join(3)
        except Exception:
            pass
        self.running = False
        self.known_pkgs.clear()
        self.known_devices.clear()
        self.emit("state", False)
