"""Fenêtre principale réelle : ouverture, pages, fermeture, demandes de l'Explorateur, pauses, planificateur."""
import subprocess
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from conftest import spin
from PySide6.QtCore import QRect
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QAbstractButton, QComboBox, QLabel, QSizePolicy

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def window(qapp, monkeypatch):
    from malryx.gui import main_window as mw
    from malryx.paths import data_dir
    data_dir("menaces.json").unlink(missing_ok=True)
    data_dir("settings.json").write_text('{"clamav": false}', encoding="utf-8")     # ClamAV : ni 1,2 Go de mémoire, ni notification
    monkeypatch.setattr(mw.NetworkMonitor, "start", lambda self: None)      # jamais d'Internet pendant les tests
    monkeypatch.setattr(qapp, "quit", lambda: None)
    made = []

    def make(**kw):
        w = mw.MainWindow(**{"start_minimized": True, **kw})
        made.append(w)
        assert spin(qapp, lambda: w._inited, 30), "démarrage inachevé"
        return w
    yield make
    for w in made:
        w.cleanup()
        w.deleteLater()
    spin(qapp, seconds=0.1)


def test_toutes_les_pages_s_ouvrent(window, qapp):
    w = window()
    assert not w.page_errors, w.page_errors
    errors = []
    w.log = errors.append
    for key in w.pages:
        w.go(key)
        assert w.stack.currentWidget() is w.pages[key]
        tabs = getattr(w.pages[key], "tabs", None)
        for i in range(tabs.count()) if tabs else ():
            tabs.setCurrentIndex(i)
            spin(qapp, seconds=0.05)
        spin(qapp, seconds=0.1)
    assert not [e for e in errors if "ERREUR" in e], errors


def cut(w):
    """Textes et boutons plus grands que la place qui leur est donnée."""
    from malryx.gui.widgets import Hint
    out = []
    for x in w.findChildren(QLabel) + w.findChildren(QAbstractButton):
        if x.isVisible() and x.text() and not isinstance(x, Hint):
            if isinstance(x, QLabel) and x.wordWrap():
                if x.heightForWidth(x.width()) > x.height() + 1:
                    out.append(("hauteur", x.text()))
            elif x.sizeHint().width() > x.width() + 1 and x.sizePolicy().horizontalPolicy() != QSizePolicy.Ignored:
                out.append(("largeur", x.text()))
    return out


def test_message_d_une_page_vide_jamais_coupe(qapp):
    """Page Appareils sans téléphone : la dernière ligne des explications manquait, selon la largeur de la fenêtre."""
    if not QFontDatabase.families():
        pytest.skip("aucune police ici : les largeurs ne veulent rien dire")
    from malryx.gui.pages_devices import HELP
    from malryx.gui.widgets import EmptyState
    e = EmptyState("phone", "Aucun téléphone sélectionné", "Branchez un téléphone Android avec le débogage USB activé.\n\n" + HELP)
    e.show()
    bad = []
    for width in range(330, 1400, 2):
        e.resize(width, 537); qapp.processEvents()
        if cut(e):
            bad.append(width)
    e.hide(); e.deleteLater()
    assert not bad, bad


class Screen:
    def __init__(self, w, h):
        self.availableGeometry = lambda: QRect(0, 0, w, h)


@pytest.mark.parametrize("w, h", [(1920, 1032), (1366, 728), (1280, 672), (1093, 566)])
def test_la_fenetre_tient_dans_l_ecran(window, qapp, w, h):
    """Vieux portable, ou Windows agrandi à 150 % : la fenêtre dépassait, « Détruire définitivement » était hors de l'écran."""
    win = window()
    win.resize(1320, 860); win._fit_screen(Screen(w, h)); win.show()
    spin(qapp, seconds=0.1)
    assert win.width() <= w and win.height() + 40 <= h, win.size()
    assert win.height() > h - 60 or win.height() == 860         # et elle utilise la place disponible
    win.go("privacy"); win.pages["privacy"].tabs.setCurrentIndex(3)
    spin(qapp, seconds=0.1)
    area, last = win.pages["privacy"].layout().itemAt(0).widget(), win.pages["privacy"].sh_go
    area.verticalScrollBar().setValue(area.verticalScrollBar().maximum())
    assert last.mapTo(win, last.rect().bottomRight()).y() < win.height(), "le bouton du bas reste inaccessible"


def test_rien_n_est_coupe_dans_la_plus_petite_fenetre(window, qapp, monkeypatch):
    """Page Appareils : « Tout sélectionner » recouvrait « Désinstaller » ; Analyse, Quarantaine, Liste autorisée : textes coupés."""
    if not QFontDatabase.families():
        pytest.skip("aucune police ici : les largeurs ne veulent rien dire")
    w = window()
    w._fit_screen(Screen(1920, 1032)); w.resize(w.minimumSize()); w.show()
    assert w.width() == 1080
    status = w.engine.status()                      # les chiffres d'un vrai PC, après des mois d'utilisation
    monkeypatch.setattr(w.engine, "status", lambda: {**status, "signatures": 1234567, "yara": 5213})
    monkeypatch.setattr(w, "clam_sig_count", lambda: 8712345)
    w.settings.data["stats"].update(scanned=123456789, threats=12345, last_scan="2026-12-26T18:00:00", last_scan_type="personnalisée")
    w.pages["dashboard"].refresh()
    bad = {}
    for key, page in w.pages.items():
        w.go(key)
        tabs = getattr(page, "tabs", None)
        for i in range(tabs.count()) if tabs else (0,):
            if tabs:
                tabs.setCurrentIndex(i)
            spin(qapp, seconds=0.1)
            if cut(page):
                bad[f"{key} {i}"] = cut(page)
        assert not page.layout().itemAt(0).widget().horizontalScrollBar().maximum(), f"{key} : trop large"
    page = w.pages["devices"]
    w.go("devices"); page.timer.stop()
    assert spin(qapp, lambda: not page._rw.isRunning())
    spin(qapp, seconds=0.1)
    page._devices_loaded(([{"serial": "adb-R58N30ABCDE-Xy12Zt._adb-tls-connect._tcp", "state": "device", "model": "SM_A528B", "modele": "Galaxy A52s 5G",
                            "fabricant": "samsung", "android": "14", "correctif": "2026-10-01", "root": True, "sources_inconnues": True}], []))
    spin(qapp, seconds=0.1)
    assert page.right.currentIndex() == 1
    if cut(page):
        bad["téléphone"] = cut(page)
    assert not bad, bad


def test_sensibilite(window):
    """« Sensibilité normal » : la valeur enregistrée était affichée telle quelle."""
    w = window()
    row = w.pages["dashboard"].e["heur"].status
    box = next(b for b in w.pages["settings"].findChildren(QComboBox) if b.findText("élevée") >= 0)
    assert row.text() == "Sensibilité normale" and box.currentText() == "normale"
    box.setCurrentIndex(box.findText("élevée"))
    w.pages["dashboard"].refresh()
    assert w.settings["sensitivity"] == "élevée" and w.settings.threshold == 25 and row.text() == "Sensibilité élevée"
    box.setCurrentIndex(box.findText("normale"))
    assert w.settings["sensitivity"] == "normal" and w.settings.threshold == 40


def test_suspects_signales_sur_le_tableau_de_bord(window, qapp, tmp_path, dialogs):
    """Une analyse trouvait un élément suspect, et le tableau de bord n'en disait rien."""
    f = tmp_path / "facture.pdf.exe"
    f.write_bytes(b"MZ" + b"powershell -enc " + b"A" * 90 + b" vssadmin delete shadows /all")
    w = window()
    scan, dash = w.pages["scan"], w.pages["dashboard"]
    w.start_scan("personnalisée", [str(f)])
    assert spin(qapp, lambda: not scan.running() and scan.new_b.isVisibleTo(scan), 30)
    assert scan.to_check() == 1
    w.go("dashboard"); dash.refresh()
    assert "1 élément(s) suspect(s)" in dash.h_sub.text()
    assert dash.fix_btn.isVisibleTo(dash) and dash.fix_btn.text() == "Voir les suspects"
    dash.fix_btn.click()
    assert w.stack.currentWidget() is scan and scan.table.rowCount() == 1
    scan.table.selectRow(0); scan.ign_btn.click()           # l'utilisateur est sûr de ce fichier
    dash.refresh()
    assert scan.to_check() == 0 and "suspect" not in dash.h_sub.text() and not dash.fix_btn.isVisibleTo(dash)


def test_quitter_sans_jamais_avoir_ouvert_la_fenetre(window, qapp):
    """Lancé avec Windows (réduit), puis « Quitter Malryx » : tout doit s'arrêter."""
    w = window()
    assert w.server.isListening()
    w.quit()
    assert w._cleaned and not w.rtp.running
    assert not w.server.isListening()       # sinon un fichier choisi à ce moment dans l'Explorateur serait perdu
    assert spin(qapp, lambda: w.sleep_mgr.stop_evt is None and w.devmon.stop_evt is None)


@pytest.mark.parametrize("how", ["visible", "cachée", "réduite"])
def test_quitter(window, qapp, how):
    w = window(start_minimized=False)
    spin(qapp, seconds=0.1)
    if how == "cachée":
        w.hide()
    elif how == "réduite":
        w.showMinimized()
    spin(qapp, seconds=0.1)
    w.quit()
    assert w._cleaned


def test_fermer_pendant_une_demande_a_powershell(qapp, monkeypatch):
    """PowerShell répond parfois en une minute (état du disque, tâches planifiées) : Malryx se ferme sans l'attendre."""
    from malryx import winsys
    from malryx.gui import workers
    monkeypatch.setattr(winsys, "IS_WIN", True)
    monkeypatch.setattr(winsys, "_PS", [sys.executable, "-c", "import time; time.sleep(300)"])
    seen, w = [], workers.FuncWorker(winsys.scheduled_tasks)
    w.result.connect(seen.append)
    w.start()
    assert spin(qapp, lambda: winsys._ASKING)
    assert workers.stop_all(60)
    spin(qapp, seconds=0.1)
    assert not seen and not winsys._ASKING       # une réponse interrompue n'est pas « aucune tâche planifiée »


def test_la_fin_du_programme_n_est_pas_un_plantage():
    """Un fil encore occupé (téléchargement…) quand Malryx se ferme : Qt terminait le programme par une erreur."""
    code = """if 1:
        import sys, time
        import main
        from PySide6.QtCore import QTimer
        from PySide6.QtWidgets import QApplication
        from malryx.gui import main_window, workers

        class Window:
            def __init__(self, **k):
                self.w = workers.FuncWorker(time.sleep, 300)
                self.w.start()
                QTimer.singleShot(300, QApplication.quit)

            def cleanup(self):
                workers.stop_all(0.2)

        main_window.MainWindow, main_window.send_to_running = Window, lambda args: False
        sys.argv = ["Malryx"]
        print("fin", flush=True)
        sys.exit(main.main())"""
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, timeout=120)
    assert r.returncode == 0 and b"fin" in r.stdout, (r.returncode, r.stderr[-600:])


def test_fermer_la_fenetre_garde_la_protection(window, qapp, monkeypatch):
    from malryx.gui import main_window as mw
    monkeypatch.setattr(mw.QSystemTrayIcon, "isSystemTrayAvailable", staticmethod(lambda: True))
    w = window(start_minimized=False)
    w.close()
    assert not w._cleaned and w.isHidden() and w.rtp.running
    w.show_window()
    assert w.isVisible()


def test_demandes_de_l_explorateur_regroupees(window, qapp, tmp_path):
    """Cinq fichiers choisis → « Analyser avec Malryx » : une seule analyse des cinq, pas la seule dernière demande."""
    w = window()
    files = [tmp_path / f"fichier {i}.txt" for i in range(5)]
    for f in files:
        f.write_text("bonjour")
    asked = [f"scan\t{f}" for f in files] + ["already"]     # « already » : double lancement au démarrage de Windows, sans effet
    # un autre programme, comme les Malryx que lance l'Explorateur ; son code de sortie : le nombre de demandes perdues
    code = "import sys; from malryx.gui.main_window import _send; sys.exit(sum(not _send(m) for m in sys.argv[1:]))"
    others = [subprocess.Popen([sys.executable, "-c", code, *part], cwd=ROOT) for part in (asked[:3], asked[3:])]
    page = w.pages["scan"]
    assert spin(qapp, lambda: page.worker is not None and not page.running() and all(p.poll() is not None for p in others), 40)
    assert [p.returncode for p in others] == [0, 0] and not w._calls and not w._asked
    assert page.worker.counts["done"] == 5


def test_demande_pendant_une_analyse(window, qapp, tmp_path):
    w = window()
    page = w.pages["scan"]
    (tmp_path / "a").mkdir()
    for i in range(400):
        (tmp_path / "a" / f"{i}.txt").write_text(str(i))
    w.start_scan("personnalisée", [str(tmp_path / "a")])
    assert page.running()
    f = tmp_path / "plus tard.txt"; f.write_text("x")
    first = page.worker
    w.ask_scan([str(f)])
    assert spin(qapp, lambda: page.worker is not first and not page.running(), 30)
    assert first.counts["done"] == 400 and page.worker.counts["done"] == 1


def test_pause_de_la_protection(window, monkeypatch):
    from malryx.gui import main_window as mw
    from malryx.settings import when
    w = window()
    assert w.settings["realtime"] and w.rtp.running
    monkeypatch.setattr(mw, "choose", lambda *a, **k: None)          # Annuler
    w.set_realtime(False)
    assert w.settings["realtime"] and w.rtp.running
    monkeypatch.setattr(mw, "choose", lambda *a, **k: 0)             # 15 minutes
    w.set_realtime(False)
    assert not w.settings["realtime"] and not w.rtp.running
    left = when(w.settings["realtime_until"]) - datetime.now()
    assert timedelta(minutes=14) < left <= timedelta(minutes=15)
    w._end_pause()
    assert not w.rtp.running
    w.settings["realtime_until"] = (datetime.now() - timedelta(seconds=1)).isoformat(timespec="seconds")
    w._end_pause()
    assert w.settings["realtime"] and w.rtp.running and w.settings["realtime_until"] is None


def test_deux_cents_menaces_ne_font_pas_deux_cents_notifications(window, monkeypatch):
    w = window()
    seen = []
    monkeypatch.setattr(w.tray, "showMessage", lambda *a: seen.append(a[0]))
    for i in range(200):
        w._on_event("threat", {"path": f"/x/{i}.exe", "verdict": "MALVEILLANT", "threat": "Test", "action": "bloqué", "treated": True})
    assert len(seen) == 4


def test_menace_non_traitee(window, qapp, tmp_path):
    """Une menace trouvée mais pas écartée reste signalée jusqu'à ce qu'elle soit traitée, même après un redémarrage."""
    from malryx.engine import MALWARE
    w = window()
    f = tmp_path / "virus.exe"; f.write_bytes(b"MZ")
    w._on_event("threat", {"path": str(f), "verdict": MALWARE, "threat": "Test", "action": "refusé", "reasons": ["essai"], "score": 100})
    assert w.pending_threats == 1 and w.side_state.text() == "Menaces à traiter"
    w.show_threats()
    from malryx.gui.main_window import history
    assert len(history.OpenThreats(w.settings)) == 1
    f.unlink()
    w.refresh_all()
    assert w.pending_threats == 0 and w.side_state.text() == "Protégé"


def test_analyse_planifiee_pendant_une_quarantaine(window, qapp, tmp_path, monkeypatch, dialogs):
    """La question de Windows reste ouverte, une analyse planifiée vide le tableau : le résultat du traitement était perdu, et les
    menaces pourtant écartées restaient signalées."""
    from malryx import history, treat
    from malryx.engine import MALWARE
    answered = threading.Event()

    def neutralize(items, progress):
        answered.wait(30)
        return [(r, "mis en quarantaine", None) for r in items]
    monkeypatch.setattr(treat, "neutralize", neutralize)
    w = window()
    page = w.pages["scan"]
    bad = [{"path": str(tmp_path / f"virus {i}.exe"), "verdict": MALWARE, "threat": "Test", "reasons": [], "score": 100} for i in (1, 2)]
    for r in bad:
        Path(r["path"]).write_bytes(b"MZ")
    w.threats.add(bad)
    w.show_threats(); page.q_btn.click()
    healthy = tmp_path / "sain.txt"; healthy.write_text("bonjour")
    w.start_scan("personnalisée", [str(healthy)], show=False)
    assert spin(qapp, lambda: not page.running() and page.new_b.isVisibleTo(page), 30)
    assert w.pending_threats == 2 and page.table.rowCount() == 0 and not page.q_btn.isEnabled()
    answered.set()
    assert spin(qapp, lambda: page.table.isEnabled())
    assert w.pending_threats == 0 and "2 élément(s)" in dialogs.last
    assert {e["path"] for e in history.entries() if e["action"] == "mis en quarantaine"} == {r["path"] for r in bad}


@pytest.mark.parametrize("freq, last, now, starts", [
    ("quotidienne", None, "2026-12-20T12:30", False),                       # tout premier lancement : pas d'analyse surprise
    ("quotidienne", "2026-12-19T12:00", "2026-12-20T12:30", True),
    ("quotidienne", "2026-12-20T12:01", "2026-12-20T12:30", False),         # déjà faite
    ("quotidienne", "2026-12-19T12:00", "2026-12-20T11:59", False),         # pas encore l'heure
    ("quotidienne", "2026-12-18T12:00", "2026-12-20T08:00", False),         # manquée depuis plus de 12 heures
    ("hebdomadaire", "2026-12-07T12:00", "2026-12-15T09:00", True),         # lundi 14 manqué : rattrapée le mardi
    ("hebdomadaire", "2026-12-14T12:05", "2026-12-18T09:00", False),
])
def test_analyse_planifiee(window, monkeypatch, freq, last, now, starts):
    from malryx.gui import main_window as mw
    w = window()

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromisoformat(now)
    monkeypatch.setattr(mw, "datetime", Clock)
    started = []
    monkeypatch.setattr(w, "start_scan", lambda *a, **k: started.append((a, k)))
    w.settings["schedule"] = {"enabled": True, "freq": freq, "time": "12:00", "day": 0, "type": "rapide", "last": last}
    w._check_schedule()
    assert started == ([(("rapide",), {"show": False})] if starts else [])
    w._check_schedule()
    assert len(started) == starts


def test_la_molette_ne_change_pas_les_reglages(window, qapp):
    from PySide6.QtCore import QPoint, QPointF, Qt
    from PySide6.QtGui import QWheelEvent
    from PySide6.QtWidgets import QAbstractSpinBox, QComboBox
    w = window(start_minimized=False)
    boxes = w.stack.findChildren(QComboBox) + w.stack.findChildren(QAbstractSpinBox)
    assert len(boxes) >= 4

    def text(b):
        return b.currentText() if isinstance(b, QComboBox) else b.text()

    def roll(b):
        qapp.sendEvent(b, QWheelEvent(QPointF(b.rect().center()), QPointF(b.mapToGlobal(b.rect().center())), QPoint(), QPoint(0, 240),
                                      Qt.NoButton, Qt.NoModifier, Qt.NoScrollPhase, False))
        return text(b)
    for b in boxes:
        assert text(b) == roll(b)
    spare = w.pages["performance"].sl_min           # choisi d'un clic, il suit la molette comme d'habitude
    w.go("performance"); w.pages["performance"].tabs.setCurrentIndex(1)
    w.activateWindow(); spare.setFocus(); spin(qapp, spare.hasFocus, 2)
    assert spare.hasFocus() and text(spare) != roll(spare)


def test_nouvelle_version_signalee_une_fois(window, qapp, monkeypatch):
    from malryx.gui import main_window as mw
    w = window()
    seen = []
    monkeypatch.setattr(w, "notify", lambda *a, **k: seen.append(a[0]))
    monkeypatch.setattr(mw.appupdate, "check", lambda s: "99.0.0")
    for _ in range(2):
        assert w.check_app_update()
        assert spin(qapp, lambda: not w._vw.isRunning())
        spin(qapp, seconds=0.05)
    assert seen == ["Malryx 99.0.0 est disponible"]
