"""Tâches en arrière-plan (QThread) : l'interface ne se fige jamais."""
import inspect
import os
import sys
import threading
import time
from concurrent.futures import ALL_COMPLETED, FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QThread, QTimer, Signal

from .. import crashlog, known, winsys
from ..engine import ERROR, MALWARE, OK, SUSPECT, is_interesting, is_noisy, is_personal, registry_result
from ..paths import Stopped, in_own_dir
from ..settings import when


STAGES = {
    "rapide": ["Mise à jour des signatures", "Analyse de la mémoire", "Éléments de démarrage",
               "Analyse du registre", "Système de fichiers", "Analyse heuristique"],
    "complète": ["Mise à jour des signatures", "Analyse de la mémoire", "Éléments de démarrage",
                 "Analyse du registre", "Système de fichiers (tous les disques)", "Analyse heuristique"],
    "personnalisée": ["Système de fichiers", "Analyse heuristique"],
}


_ALIVE = set()


class Worker(QThread):
    """Fil gardé en mémoire jusqu'à sa vraie fin : recharger une page avant la fin du chargement précédent remplace
    la référence, et Qt ferme brutalement l'application si un QThread est détruit pendant qu'il tourne."""
    def start(self, *a):
        _ALIVE.add(self)
        self.finished.connect(self._release)
        super().start(*a)

    def _release(self):
        self.wait()
        QTimer.singleShot(0, lambda: _ALIVE.discard(self))


def stop_all(timeout=3):
    """Fermeture de Malryx : chaque fil est prié de s'arrêter, et a un peu de temps pour le faire. Vrai si tous l'ont fait."""
    for w in list(_ALIVE):
        if hasattr(w, "cancel"):
            w.cancel()
    end = time.monotonic() + timeout
    while left := [w for w in list(_ALIVE) if w.isRunning()]:
        if time.monotonic() > end:
            return False
        winsys.stop_asking()        # à chaque tour : un même fil peut poser plusieurs questions à PowerShell
        left[0].wait(50)
    return True


def leave(code):
    """Fin du programme. Un fil encore occupé (téléchargement, copie depuis un téléphone) n'est pas attendu : Windows l'arrête
    avec Malryx. Sans cela, Qt affiche une erreur fatale en le détruisant."""
    if any(w.isRunning() for w in list(_ALIVE)):
        for s in (sys.stdout, sys.stderr):
            try:
                s.flush()
            except (AttributeError, OSError, ValueError):
                pass
        os._exit(code)
    return code


def busy(worker, again):
    """Chargement déjà en cours ? Si oui, `again` sera appelé une seule fois à la fin, au lieu d'empiler les chargements."""
    if worker is None or not worker.isRunning():
        return False
    if not getattr(worker, "again", None):
        worker.again = again
        worker.finished.connect(lambda: QTimer.singleShot(0, again))
    return True


THREADS = max(2, min(8, os.cpu_count() or 4))      # un fichier par cœur : au-delà, les moteurs se gênent (mesuré)
ENGINES_WAIT = 300          # secondes d'attente au plus pour que ClamAV et YARA finissent de charger


class ScanWorker(Worker):
    progress = Signal(int, int, str)     # fait, total, élément courant
    stage = Signal(int, str)             # index, "running" | "done"
    found = Signal(dict)                 # résultat MALVEILLANT / SUSPECT
    done = Signal(dict)                  # résumé

    def __init__(self, engine, settings, mode, paths=(), clamav=None, parent=None):
        super().__init__(parent)
        self.engine, self.settings, self.mode, self.paths = engine, settings, mode, list(paths)
        self.clamav = clamav
        self._cancel = False
        self._resume = threading.Event(); self._resume.set()
        self._idle = 0.0                        # durée des pauses
        self.results = []
        self.counts = {"done": 0, "bad": 0, "sus": 0, "unread": 0, "known": 0}
        self.stage_names = STAGES[mode]
        self.errors, self.notes = [], []        # étapes en panne ; remarques utiles à l'utilisateur
        self.seen_global, self.unread = set(), set()        # fichiers analysés ; parmi eux, ceux qui n'ont pas pu être lus
        self.total = 0          # 0 : encore inconnu
        self._shown = 0.0
        self.known = None

    def cancel(self):
        self._cancel = True
        if not self._resume.is_set():
            self.pause(False)

    def pause(self, p):
        self._idle += -time.time() if p else time.time()
        self._resume.clear() if p else self._resume.set()

    def cancelled(self):
        return self._cancel

    def _record(self, r):
        self.counts["done"] += 1
        if r["verdict"] == MALWARE:
            self.counts["bad"] += 1
        elif r["verdict"] == SUSPECT:
            self.counts["sus"] += 1
        elif r["verdict"] == ERROR:
            self.counts["unread"] += 1
            self.unread.add(os.path.normcase(r["path"]))
        self.counts["known"] += bool(r.get("known"))
        if r["verdict"] in (MALWARE, SUSPECT):
            self.results.append(r)
            self.found.emit(r)

    def _scan_many(self, items):
        """items : itérable de (chemin, raison). Analyse sur plusieurs fils."""
        pending = set()
        with ThreadPoolExecutor(max_workers=THREADS) as ex:
            def drain(block):
                nonlocal pending
                if not pending:
                    return
                fin, pending = wait(pending, return_when=ALL_COMPLETED if block else FIRST_COMPLETED)
                for f in fin:
                    if f.cancelled():
                        continue
                    r = f.result()
                    self._record(r)
                    now = time.monotonic()
                    if now - self._shown >= 0.1:            # dix fois par seconde suffisent : l'affichage ne ralentit pas l'analyse
                        self._shown = now
                        self.progress.emit(self.counts["done"], self.total and max(self.total, self.counts["done"]), r["path"])
            for path, extra in items:
                if self._cancel:
                    break
                self._resume.wait()
                key = os.path.normcase(path)
                if key in self.seen_global or self.settings.is_excluded(path):
                    continue
                self.seen_global.add(key)
                pending.add(ex.submit(self._scan_one, path, extra))
                if len(pending) >= 16:
                    drain(False)
            if self._cancel:
                for f in pending:
                    f.cancel()
            else:
                drain(True)

    def _scan_one(self, path, extra):
        """Ne lève jamais d'exception : un seul fichier ne doit pas arrêter toute l'analyse."""
        try:
            stamp = winsys.stamp(path) if self.known else None
            if stamp and self.known.has(path, stamp):
                return {"path": path, "verdict": OK, "reasons": [], "known": True}
            r = self.engine.scan_file(path, fresh=True)
            if stamp and self.engine.surely_clean(r):
                self.known.add(path, stamp)
        except Exception as e:
            return {"path": str(path), "verdict": ERROR, "sha256": None, "reasons": [f"{type(e).__name__}: {e}"]}
        if extra:
            r["reasons"].append(extra)
        return r

    def _wait_engines(self):
        """Lancée juste après l'ouverture de Malryx, l'analyse attend ses moteurs : sans eux, « Aucune menace » serait trompeur."""
        t0 = time.time()
        while True:
            late = [] if self.engine.rules_ready.is_set() else ["les règles YARA"]
            if self.engine.clam_expected() and self.clamav.state == "chargement":
                late.append("ClamAV")
            if self._cancel:
                raise Stopped
            waited = int(time.time() - t0)
            if not late or waited >= ENGINES_WAIT:
                break
            self.progress.emit(self.counts["done"], 0, f"Chargement des moteurs : {' et '.join(late)} ({waited} s)…")
            time.sleep(0.25)
        if late:
            self.notes.append(f"Chargement trop long ({' et '.join(late)}) : analyse faite avec les autres moteurs.")
        elif self.engine.clam_expected() and not self.clamav.ready:
            self.notes.append("ClamAV n'est pas actif : analyse faite avec les autres moteurs (Réglages → Tester ClamAV).")

    def _update(self):
        """Première étape : signatures à jour (au plus une fois par jour, seulement si une connexion est autorisée)."""
        self.progress.emit(0, 0, "Vérification des signatures…")
        self.engine.reload()
        last = when(self.settings["stats"].get("last_update"))
        if not (self.clamav and self.settings["update_auto"]) or self.settings["offline"] \
                or last and (datetime.now() - last).total_seconds() <= 86400:
            return
        from .. import sigupdate

        def tell(m):
            if self._cancel:
                raise Stopped
            self.progress.emit(0, 0, m)
        try:
            ok, _ = sigupdate.update_all(self.clamav, self.settings, progress=tell)
        except Exception:
            ok = False
        if not ok:
            self.notes.append("Les signatures n'ont pas pu être mises à jour.")
            return
        self.settings.data["stats"]["last_update"] = datetime.now().isoformat(timespec="minutes")
        if self.settings["clamav"] and self.clamav.has_db():
            self.clamav.reload_or_start()
        self.engine.reload()

    def _folders(self, roots, stop):
        """(filtrer, fichiers) de chaque dossier à analyser. filtrer : analyse rapide, hors des dossiers personnels ; seuls les
        programmes, scripts et archives y comptent, et les caches sont sautés."""
        for here, dirs, files in winsys.walk(roots, stop):
            low = here.lower().rstrip(os.sep) + os.sep
            only_code = self.mode == "rapide" and not is_personal(low)
            if low.endswith(("\\$recycle.bin\\", "\\system volume information\\")) or only_code and is_noisy(low) \
                    or in_own_dir(here) or self.settings.is_excluded(here):
                dirs.clear()
            else:
                yield only_code, files

    def _files(self, roots):
        yield from ((str(r), None) for r in roots if os.path.isfile(r))
        for only_code, files in self._folders([r for r in roots if os.path.isdir(r)], self.cancelled):
            for f in files:
                if not only_code or is_interesting(f):
                    yield f.path, None

    def _count(self, roots, base, stop):
        """Total à analyser, compté pendant que l'analyse avance déjà : elle n'attend pas un second parcours du disque."""
        n = sum(1 for r in roots if os.path.isfile(r))
        for only_code, files in self._folders([r for r in roots if os.path.isdir(r)], stop):
            n += sum(is_interesting(f, check_header=False) for f in files) if only_code else len(files)
        if not stop():
            self.total = base + n

    # ---------- étapes ----------
    def _stage(self, name, roots):
        if name.startswith("Mise à jour"):
            self._update()
            self._wait_engines()
        elif name.startswith("Analyse de la mémoire"):
            procs = winsys.running_executables()
            self.total = len(procs)
            self._scan_many((exe, f"processus actif (PID {', '.join(map(str, pids[:3]))})") for exe, pids in procs.items())
        elif name.startswith("Éléments de démarrage"):
            self.progress.emit(self.counts["done"], 0, "Lecture des éléments de démarrage et des tâches planifiées…")
            items = [it for it in winsys.all_startup_items() if it.get("exe") and Path(it["exe"]).is_file()]
            self.total = self.counts["done"] + len(items)
            self._scan_many((it["exe"], f"{it['source']} : {it['name']}") for it in items)
        elif name.startswith("Analyse du registre"):
            self.progress.emit(self.counts["done"], 0, "Recherche de détournements (Winlogon, IFEO, AppInit)…")
            for r in map(registry_result, winsys.registry_findings()):
                if not self.settings.is_excluded(r["path"]):
                    self._record(r)
        elif name.startswith("Système de fichiers"):
            if self.mode == "personnalisée":
                self._wait_engines()
            self.total, over = 0, threading.Event()
            threading.Thread(target=self._count, args=(roots, self.counts["done"], lambda: self._cancel or over.is_set()),
                             daemon=True, name="scan-count").start()
            fp = None
            if self.mode == "rapide" and self.settings["remember_clean"]:
                fp = self.engine.fingerprint()
                self.known = known.KnownFiles(fp)
            try:
                self._scan_many(self._files(roots))
            finally:
                over.set()
                if self.known and self.engine.fingerprint() == fp:      # signatures changées en cours de route : rien n'est retenu
                    self.known.save(complete=not self._cancel)
                self.known = None
        elif name.startswith("Analyse heuristique"):
            self.progress.emit(self.counts["done"], self.counts["done"], "Corrélation des résultats…")
            time.sleep(0.3)

    def run(self):
        """Quoi qu'il arrive, `done` est émis : l'écran ne reste jamais bloqué sur « Analyse en cours… »."""
        t0 = time.time()
        try:
            roots = (winsys.risky_dirs() if self.mode == "rapide" else
                     winsys.full_scan_dirs() if self.mode == "complète" else [Path(p) for p in self.paths])
            for i, name in enumerate(self.stage_names):
                if self._cancel:
                    break
                if self.clamav:
                    self.clamav.discreet(True)      # à chaque étape : ClamAV a pu redémarrer entre-temps
                self.stage.emit(i, "running")
                try:
                    self._stage(name, roots)
                except Stopped:
                    break
                except Exception as e:      # une étape en panne n'empêche pas les suivantes, mais l'utilisateur le saura
                    self.errors.append(f"{name} : {type(e).__name__}: {e}")
                    crashlog.write_report(*sys.exc_info(), context=f"Analyse, étape « {name} »")
                self.stage.emit(i, "done")
        except Exception as e:
            self.errors.append(f"{type(e).__name__}: {e}")
            crashlog.write_report(*sys.exc_info(), context="Analyse")
        finally:
            if self.clamav:
                self.clamav.discreet(False)
            n = self.counts["done"]
            self.progress.emit(n, max(n, 1), "")
            st = self.settings.data["stats"]
            st["scanned"] += n
            if not self._cancel:
                st["last_scan"] = datetime.now().isoformat(timespec="minutes")
                st["last_scan_type"] = self.mode
            try:
                self.settings.save()
            except OSError:
                pass
            self.done.emit({"count": n, "malware": self.counts["bad"], "suspect": self.counts["sus"],
                            "unread": self.counts["unread"], "known": self.counts["known"], "errors": self.errors,
                            "notes": self.notes, "seconds": max(0, time.time() - t0 - max(0, self._idle)), "cancelled": self._cancel,
                            "mode": self.mode})


class AndroidScanWorker(Worker):
    progress = Signal(int, int, str)
    found = Signal(dict)
    done = Signal(dict)

    def __init__(self, adb, engine, serial, include_system=False, storage=False, parent=None):
        super().__init__(parent)
        self.adb, self.engine, self.serial = adb, engine, serial
        self.include_system, self.storage = include_system, storage
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        from ..android import scan_device
        t0 = time.time()

        def found(r):
            if "package" not in r:
                r["package"] = "📁 " + r["path"]
            self.found.emit(r)
        try:
            self.progress.emit(0, 0, "Lecture de la liste des applications…")
            results, failed = scan_device(self.adb, self.engine, self.serial, self.include_system, self.storage, found,
                                          lambda: self._cancel, self.progress.emit)
        except Exception as e:
            self.done.emit({"error": str(e)})
            return
        self.engine.settings.bump("scanned", len(results))
        self.done.emit({"count": len(results), "malware": sum(r["verdict"] == MALWARE for r in results),
                        "suspect": sum(r["verdict"] == SUSPECT for r in results), "failed": failed,
                        "seconds": time.time() - t0, "cancelled": self._cancel})


class FuncWorker(Worker):
    """Exécute une fonction quelconque en arrière-plan."""
    result = Signal(object)
    line = Signal(str)

    def __init__(self, fn, *args, parent=None, **kw):
        super().__init__(parent)
        self.fn, self.args, self.kw = fn, args, kw

    def run(self):
        try:
            self.result.emit(self.fn(*self.args, **self.kw))
        except Stopped:             # Malryx se ferme
            pass
        except Exception as e:
            self.result.emit(e)


class TaskWorker(Worker):
    """Fonction longue avec messages de progression : fn(*args, progress=callback). Après cancel(), elle s'arrête au message
    suivant et rien n'est renvoyé ; si elle accepte `cancel`, elle rend d'elle-même ce qu'elle a déjà trouvé."""
    progress = Signal(str)
    result = Signal(object)

    def __init__(self, fn, *args, parent=None, **kw):
        super().__init__(parent)
        self.fn, self.args, self.kw = fn, args, kw
        self._cancel = False
        self._soft = "cancel" in inspect.signature(fn).parameters
        if self._soft:
            self.kw["cancel"] = self.cancelled

    def cancel(self):
        self._cancel = True

    def cancelled(self):
        return self._cancel

    def _tell(self, msg):
        if self._cancel and not self._soft:
            raise Stopped
        self.progress.emit(msg)

    def run(self):
        try:
            self.result.emit(self.fn(*self.args, progress=self._tell, **self.kw))
        except Stopped:
            pass
        except Exception as e:
            self.result.emit(e)


class PcScanWorker(Worker):
    step = Signal(str, int, int)
    done = Signal(object)

    def __init__(self, app, parent=None):
        super().__init__(parent)
        self.app = app
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        from .. import pcscan
        try:
            self.done.emit(pcscan.run(self.app, lambda s, i, n: self.step.emit(s, i, n), lambda: self._cancel))
        except Exception as e:
            self.done.emit(e)
