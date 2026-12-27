"""Journal des erreurs et rapport de plantage.

N'importe pas Qt : utilisable dès la première ligne de main.py, même si une dépendance manque.
- sys.stdout / sys.stderr (inexistants dans un exe sans console) sont redirigés vers malryx-console.log ;
- toute exception non gérée (fil principal ou secondaire) est écrite dans un rapport daté ;
- une erreur fatale affiche une boîte de dialogue Windows native (sans Qt) avec le chemin du rapport.
"""
import datetime as _dt
import os
import platform
import sys
import threading
import traceback

from .paths import IS_WIN, data_dir

ERRORS = []          # exceptions capturées pendant l'exécution (utilisé par l'autotest)
_installed = False
_seen = set()        # une même erreur répétée (minuterie…) ne produit qu'un seul rapport


def log_dir():
    return data_dir("journaux")


def _env_summary():
    from .paths import FROZEN, VERSION
    lines = [f"Malryx {VERSION} · Python {sys.version.split()[0]} · {'exe' if FROZEN else 'sources'}",
             f"Système : {platform.platform()} · {platform.machine()}",
             f"Exécutable : {sys.executable}",
             f"Ressources : {getattr(sys, '_MEIPASS', '(sources)')}",
             f"Données : {data_dir()}"]
    try:
        from . import winsys
        lines.append(f"Administrateur : {'oui' if winsys.is_admin() else 'non'}")
    except Exception:
        pass
    return "\n".join(lines)


def write_report(exc_type, exc, tb, context="Erreur non gérée"):
    key = (context, "".join(traceback.format_exception(exc_type, exc, tb, limit=6)))
    if key in _seen:
        return log_dir() / "plantage-(déjà enregistré).txt", ""
    _seen.add(key)
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    path = log_dir() / f"plantage-{stamp}.txt"
    text = (f"{context} – {_dt.datetime.now():%d/%m/%Y %H:%M:%S}\n{_env_summary()}\n\n"
            + "".join(traceback.format_exception(exc_type, exc, tb)))
    try:
        path.write_text(text, encoding="utf-8")
    except OSError:
        pass
    ERRORS.append({"context": context, "type": exc_type.__name__, "message": str(exc),
                   "traceback": "".join(traceback.format_exception(exc_type, exc, tb))})
    return path, text


def message_box(title, text, ask_open=False):
    """Boîte de dialogue native (Windows) ; renvoie True si l'utilisateur a choisi « Oui »."""
    if os.environ.get("MALRYX_SELFTEST"):      # autotest automatique : jamais de fenêtre bloquante
        print(f"{title}\n{text}", file=sys.stderr)
        return False
    if IS_WIN:
        import ctypes
        flags = 0x10 | 0x40000 | (0x4 if ask_open else 0x0)   # icône erreur, au premier plan, Oui/Non
        return ctypes.windll.user32.MessageBoxW(None, text, title, flags) == 6
    print(f"{title}\n{text}", file=sys.__stderr__ or sys.stderr)
    return False


def open_file(path):
    try:
        if IS_WIN:
            os.startfile(str(path))
    except OSError:
        pass


def fatal(exc_type, exc, tb, context="Malryx n'a pas pu démarrer"):
    path, _ = write_report(exc_type, exc, tb, context)
    short = f"{exc_type.__name__} : {exc}"
    if len(short) > 400:
        short = short[:400] + "…"
    if message_box("Malryx – erreur",
                   f"{context}.\n\n{short}\n\nLe rapport complet a été enregistré ici :\n{path}\n\n"
                   "Ouvrir le rapport ? (envoyez-le pour obtenir de l'aide)", ask_open=True):
        open_file(path)
    return path


def _excepthook(exc_type, exc, tb):
    if issubclass(exc_type, KeyboardInterrupt):
        return
    write_report(exc_type, exc, tb, "Exception non gérée (l'application continue)")


def _thread_hook(args):
    if args.exc_type is SystemExit:
        return
    write_report(args.exc_type, args.exc_value, args.exc_traceback,
                 f"Exception dans le fil « {args.thread.name if args.thread else '?'} »")


class _LogStream:
    """Remplace stdout/stderr absents (exe fenêtré) : rien n'est perdu, rien ne plante sur print()."""
    def __init__(self, path):
        self._f = open(path, "a", encoding="utf-8", buffering=1)
        self._lock = threading.Lock()

    def write(self, s):
        with self._lock:
            try:
                self._f.write(s)
            except (OSError, ValueError):
                pass
        return len(s)

    def flush(self):
        try:
            self._f.flush()
        except (OSError, ValueError):
            pass

    def isatty(self):
        return False


def install():
    """À appeler en tout début de programme."""
    global _installed
    if _installed:
        return
    _installed = True
    if IS_WIN:
        try:
            import ctypes
            # Pas de boîte « DLL introuvable » bloquante pour les processus enfants (clamd, adb) :
            # l'échec est détecté et journalisé par Malryx à la place.
            ctypes.windll.kernel32.SetErrorMode(0x0001 | 0x8000)   # SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX
        except Exception:
            pass
    _purge_old()
    try:
        stream = _LogStream(log_dir() / "malryx-console.log")
        if sys.stdout is None:
            sys.stdout = stream
        if sys.stderr is None:
            sys.stderr = stream
    except OSError:
        pass
    sys.excepthook = _excepthook
    threading.excepthook = _thread_hook


def _purge_old(keep=20):
    """Avant d'ouvrir le journal : Windows ne laisse pas raccourcir un fichier ouvert."""
    for p in sorted(log_dir().glob("plantage-*.txt"), reverse=True)[keep:]:
        try:
            p.unlink()
        except OSError:
            pass
    for name, limit in (("journaux/malryx-console.log", 2), ("malryx.log", 4), ("historique.jsonl", 8)):
        trim(data_dir() / name, limit << 20)


def trim(path, limit):
    """Fichier qui grossit sans fin : au-delà de `limit` octets, seule la moitié la plus récente est gardée."""
    try:
        if os.path.getsize(path) <= limit:
            return
        with open(path, "rb") as f:
            f.seek(-limit // 2, os.SEEK_END)
            f.readline()                        # ligne coupée
            tail = f.read()
        tmp = f"{path}.tmp"
        with open(tmp, "wb") as f:
            f.write(tail)
        os.replace(tmp, path)
    except OSError:
        pass


def install_qt_handler():
    """Messages internes de Qt (plugins manquants, avertissements) → journal."""
    try:
        from PySide6.QtCore import QtMsgType, qInstallMessageHandler

        def handler(mode, ctx, msg):
            level = {QtMsgType.QtDebugMsg: "debug", QtMsgType.QtInfoMsg: "info", QtMsgType.QtWarningMsg: "avertissement",
                     QtMsgType.QtCriticalMsg: "critique", QtMsgType.QtFatalMsg: "FATAL"}.get(mode, "?")
            if mode == QtMsgType.QtDebugMsg:
                return
            try:
                sys.stderr.write(f"[Qt {level}] {msg}\n")
            except Exception:
                pass
            if mode == QtMsgType.QtFatalMsg:
                try:
                    raise RuntimeError(f"Erreur fatale de Qt : {msg}")
                except RuntimeError:
                    fatal(*sys.exc_info(), context="Erreur fatale de la bibliothèque graphique Qt")
        qInstallMessageHandler(handler)
    except Exception:
        pass
