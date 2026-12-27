"""Tests de non-régression : chaque test reproduit un vrai bug corrigé. Lancés sur un vrai Windows par le build GitHub
(build.ps1), avant la compilation. Ici ou sur un PC :

    python -m pytest tests

Tout se passe dans un dossier temporaire : ni les données, ni les réglages, ni les dossiers de l'utilisateur ne sont touchés.
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# avant tout import de malryx : plusieurs modules calculent leurs dossiers à l'import
_BASE = Path(tempfile.mkdtemp(prefix="tests_mlx_")).resolve()       # nom complet, jamais le nom court (C:\\Users\\RUNNER~1)
for var, sub in (("HOME", "home"), ("USERPROFILE", "home"), ("LOCALAPPDATA", "home/AppData/Local"), ("OneDrive", "home/OneDrive"),
                 ("APPDATA", "home/AppData/Roaming"), ("PROGRAMDATA", "commun"), ("PUBLIC", "public"),
                 ("TEMP", "temp"), ("TMP", "temp"), ("TMPDIR", "temp")):
    d = _BASE / sub
    d.mkdir(parents=True, exist_ok=True)
    os.environ[var] = str(d)
tempfile.tempdir = None
os.environ["USERNAME"] = os.environ["USER"] = f"tests{os.getpid()}"      # jamais les demandes du Malryx déjà ouvert sur ce PC
os.environ["MALRYX_SELFTEST"] = "1"          # jamais de boîte de dialogue bloquante
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt":                          # la vraie police de Windows : les textes ont leur vraie largeur
    os.environ.setdefault("QT_QPA_FONTDIR", os.path.join(os.environ["SystemRoot"], "Fonts"))

import pytest  # noqa: E402

from malryx import winsys  # noqa: E402

winsys._SHELL_FOLDERS = r"Software\Malryx\Tests"      # Documents déplacé dans OneDrive : les tests surveilleraient le vrai dossier


def pytest_sessionfinish():
    """Un chargement encore en cours à la fin des tests : Python se terminerait par une erreur, et le build échouerait."""
    from malryx.gui.workers import stop_all
    stop_all(60)


@pytest.fixture
def home():
    return Path.home()


@pytest.fixture
def settings():
    """Réglages neufs, toujours hors ligne."""
    from malryx.paths import data_dir
    from malryx.settings import Settings
    data_dir("settings.json").unlink(missing_ok=True)
    s = Settings()
    s.data["offline"] = True
    return s


@pytest.fixture
def engine(settings):
    """Moteur réel (règles YARA intégrées), sans ClamAV."""
    from malryx.engine import Engine
    e = Engine(settings, None, log=lambda m: None)
    yield e
    e.hashdb.close()


@pytest.fixture(scope="session")
def qapp():
    from PySide6.QtWidgets import QApplication
    from malryx.gui.theme import QSS
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion"); app.setStyleSheet(QSS)      # la vraie apparence : largeurs, hauteurs, boutons
    return app


def run_worker(qapp, worker, timeout=30):
    """Exécute un Worker (QThread) et renvoie ce que ses signaux ont transmis."""
    import time
    got = {"found": [], "done": [], "result": []}
    for name, out in got.items():
        sig = getattr(worker, name, None)
        if sig is not None:
            sig.connect(out.append)
    worker.start()
    t0 = time.time()
    while worker.isRunning() and time.time() - t0 < timeout:
        qapp.processEvents(); time.sleep(0.01)
    for _ in range(20):
        qapp.processEvents(); time.sleep(0.005)
    assert not worker.isRunning(), "le fil ne se termine pas"
    return got


def spin(qapp, until=lambda: False, seconds=10):
    """Laisse vivre l'interface jusqu'à ce que `until` soit vrai (ou que le délai soit passé)."""
    import time
    end = time.time() + seconds
    while time.time() < end and not until():
        qapp.processEvents(); time.sleep(0.01)
    return until()


class Dialogs:
    """Remplace les boîtes de dialogue : textes affichés, et réponse donnée aux questions."""
    def __init__(self):
        self.texts, self.yes, self.choice, self.picked = [], True, 0, []

    @property
    def last(self):
        return self.texts[-1] if self.texts else ""


@pytest.fixture
def dialogs(monkeypatch):
    from malryx.gui import (common, main_window, pages_cleanup, pages_devices, pages_history, pages_pcscan, pages_performance,
                            pages_privacy, pages_protection, pages_scan, pages_settings, pages_tools)
    d = Dialogs()

    def say(result):
        def shown(parent, title, text, *a, **k):
            d.texts.append(text)
            return result()
        return shown
    fakes = {"info": say(lambda: None), "confirm": say(lambda: d.yes), "choose": say(lambda: d.choice), "pick": say(lambda: d.picked),
             "offer_admin": say(lambda: None)}
    for m in (common, main_window, pages_cleanup, pages_devices, pages_history, pages_pcscan, pages_performance, pages_privacy,
              pages_protection, pages_scan, pages_settings, pages_tools):
        for name, fake in fakes.items():
            if hasattr(m, name):
                monkeypatch.setattr(m, name, fake)
    return d


@pytest.fixture
def app(engine, settings, qapp):
    """Le minimum dont une page a besoin pour fonctionner, sans la fenêtre principale."""
    from malryx.history import OpenThreats
    from malryx.paths import data_dir
    data_dir("menaces.json").unlink(missing_ok=True)

    class App:
        adb = clamav = sleep_mgr = None
        audit_score, pending_threats = None, 0

        def __init__(self):
            self.engine, self.settings, self.logs, self.notes, self.calls = engine, settings, [], [], []
            self.threats, self.android_devices, self.usb_drives = OpenThreats(settings), [], []

        def log(self, m):
            self.logs.append(m)

        def notify(self, *a, **k):
            self.notes.append(a)

        def close_threats(self, results, treated=False):
            self.threats.close(results, treated)

        def __getattr__(self, name):
            if name in ("refresh_all", "show_threats", "start_scan", "go", "relaunch_admin", "after_scan"):
                return lambda *a, **k: self.calls.append((name, *a))
            raise AttributeError(name)
    return App()
