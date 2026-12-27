"""Pages de Malryx utilisées comme par quelqu'un : cocher, cliquer, confirmer. Les boîtes de dialogue répondent toutes seules."""
import os
import shutil
import subprocess
import time

import psutil
import pytest
from conftest import spin
from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl
from PySide6.QtGui import QDropEvent
from PySide6.QtWidgets import QLabel

from malryx import diskspace, winsys
from malryx.engine import MALWARE, SUSPECT

BIG = 200 * 1024


# ---------------------------------------------------------------- résultats d'analyse
def test_tableau_rempli_a_nouveau_pendant_une_question(app, dialogs, monkeypatch):
    """Une analyse planifiée démarrait pendant « Ne plus jamais signaler… ? » : une autre ligne était marquée, ou aucune."""
    from malryx.gui import pages_scan
    page = pages_scan.ScanPage(app)
    a, b = ({"path": f"/x/{n}", "verdict": SUSPECT, "threat": n, "reasons": [n]} for n in "ab")
    page.show_results("Éléments suspects", [a, b])
    monkeypatch.setattr(pages_scan, "confirm", lambda *_: page.show_results("Éléments suspects", [b, a]) or True)
    page.table.selectRow(0); page.ign_btn.click()
    assert [page.table.item(r, 1).text() for r in (0, 1)] == [SUSPECT, "AUTORISÉ"]
    assert page.to_check() == 1 and page.q_btn.isEnabled() and app.settings.is_excluded("/x/a")


def test_petite_taille_lisible(app, qapp):
    """Un script de 3 Ko s'affichait « 0.00 Mo »."""
    from malryx.gui.common import DetailDialog
    d = DetailDialog(None, {"path": "/x/a.js", "verdict": MALWARE, "size": 3000})
    assert "2.9 Ko" in [x.text() for x in d.findChildren(QLabel)]


# ---------------------------------------------------------------- nettoyage
@pytest.fixture
def cleanup(app, dialogs):
    from malryx.gui.pages_cleanup import CleanupPage
    return CleanupPage(app)


def search(qapp, page, button):
    button.click()
    assert spin(qapp, lambda: not page.jobs[button].isRunning() and button.text() == "Rechercher")


def test_doublons_du_debut_a_la_fin(cleanup, qapp, tmp_path, dialogs):
    data = os.urandom(BIG)
    for i, name in enumerate(("original.bin", "copie 1.bin", "copie 2.bin")):
        (tmp_path / name).write_bytes(data)
        os.utime(tmp_path / name, (1e9 + i, 1e9 + i))
    cleanup.dup_roots = [tmp_path]
    search(qapp, cleanup, cleanup.d_an)
    assert "1 groupe(s)" in cleanup.d_info.text()
    (tmp_path / "copie 2.bin").write_bytes(b"modifiee entre-temps")     # plus un doublon : ne doit pas être supprimée
    cleanup.d_go.click()
    assert spin(qapp, lambda: "envoyé(s)" in dialogs.last)
    assert sorted(f.name for f in tmp_path.iterdir()) == ["copie 2.bin", "original.bin"]
    assert "1 fichier(s) envoyé(s)" in dialogs.last and "modifié" in dialogs.last


def test_tout_cocher_garde_un_exemplaire(cleanup, qapp, tmp_path):
    for n in "abc":
        (tmp_path / n).write_bytes(b"x" * BIG)
    cleanup.dup_roots = [tmp_path]
    search(qapp, cleanup, cleanup.d_an)
    top = cleanup.d_tree.topLevelItem(0)
    for i in range(top.childCount()):
        top.child(i).setCheckState(0, Qt.Checked)
    cleanup.d_go.click()
    assert spin(qapp, lambda: len(list(tmp_path.iterdir())) == 1)


def test_recherche_arretee(cleanup, qapp, tmp_path, monkeypatch):
    """Impossible d'arrêter une recherche sur un gros disque : il fallait fermer Malryx."""
    def endless(roots, progress=None, cancel=None):
        while not cancel():
            time.sleep(0.01)
        return []
    monkeypatch.setattr(diskspace, "find_duplicates", endless)
    cleanup.d_an.click()
    spin(qapp, seconds=0.1)
    assert cleanup.d_an.text() == "Arrêter"
    cleanup.d_an.click()
    assert spin(qapp, lambda: cleanup.d_an.text() == "Rechercher") and "arrêtée" in cleanup.d_info.text()


def test_un_tableau_vide_dit_quoi_faire(cleanup, qapp, tmp_path):
    """Un tableau vide n'expliquait rien : fallait-il cliquer, attendre, ou n'y avait-il rien ?"""
    cleanup.resize(900, 600); cleanup.show(); cleanup.tabs.setCurrentIndex(1)
    hint = cleanup.d_hint
    assert hint.isVisible() and "Rechercher" in hint.text() and hint.size() == cleanup.d_tree.viewport().size()
    cleanup.dup_roots = [tmp_path]
    cleanup.d_an.click()
    assert "en cours" in hint.text()
    assert spin(qapp, lambda: cleanup.d_an.text() == "Rechercher")
    assert hint.isVisible() and hint.text() == "Rien trouvé."
    for n in "ab":
        (tmp_path / n).write_bytes(b"x" * BIG)
    search(qapp, cleanup, cleanup.d_an)
    assert not hint.isVisible() and cleanup.d_tree.topLevelItemCount() == 1
    cleanup.hide()


def test_gros_fichiers(cleanup, qapp, tmp_path, monkeypatch, dialogs):
    f = tmp_path / "film.mkv"
    with open(f, "wb") as h:
        h.truncate(150 * 1024 * 1024)
    real = diskspace.find_big_files
    monkeypatch.setattr(diskspace, "find_big_files", lambda roots, mb, progress=None, cancel=None: real([tmp_path], mb, 300, progress, cancel))
    search(qapp, cleanup, cleanup.b_an)
    assert cleanup.b_table.rowCount() == 1
    cleanup.b_go.click()
    assert "Cochez" in dialogs.last and f.exists()
    cleanup.b_table.item(0, 0).setCheckState(Qt.Checked)
    cleanup.b_go.click()
    assert spin(qapp, lambda: cleanup.b_table.rowCount() == 0) and not f.exists()


# ---------------------------------------------------------------- confidentialité
@pytest.fixture
def privacy_page(app, dialogs):
    from malryx.gui.pages_privacy import PrivacyPage
    return PrivacyPage(app)


def test_destructeur_par_glisser_deposer(privacy_page, qapp, tmp_path, dialogs):
    """Glisser un fichier dans la liste ne faisait rien, et « Dossier » annulé ajoutait une ligne vide."""
    p = privacy_page
    f, d = tmp_path / "secret.txt", tmp_path / "dossier"
    f.write_text("x"); d.mkdir(); (d / "a.txt").write_text("y")
    mime = QMimeData(); mime.setUrls([QUrl.fromLocalFile(str(f)), QUrl.fromLocalFile(str(d)), QUrl("https://example.com")])
    p.sh_list.dropEvent(QDropEvent(QPointF(5, 5), Qt.CopyAction | Qt.MoveAction, mime, Qt.LeftButton, Qt.NoModifier))
    p._sh_add([""]); p._sh_add([str(f)])
    assert [p.sh_list.item(i).text() for i in range(p.sh_list.count())] == [str(f), str(d)]
    p.sh_go.click()
    assert str(f) in dialogs.last                           # la question nomme ce qui va être détruit
    assert spin(qapp, lambda: p.sh_go.isEnabled() and p.sh_list.count() == 0)
    assert not f.exists() and not d.exists() and p.sh_info.text() == "2 fichier(s) détruit(s)"


def test_destructeur_refuse_les_dossiers_essentiels(privacy_page, dialogs, home):
    privacy_page._sh_add([str(home), os.path.abspath(os.sep)])
    assert privacy_page.sh_list.count() == 0 and "refuse" in dialogs.last


def test_resultat_du_nettoyage_des_traces_reste_affiche(privacy_page):
    """« 320 Mo de traces effacées » était remplacé aussitôt par « 3 navigateur(s) détecté(s) »."""
    p = privacy_page
    p._traces_cleaned((320e6, ["Firefox"]))
    p._traces_loaded([])
    assert "traces effacées" in p.t_info.text() and "Firefox" in p.t_info.text()
    p._traces_loaded([])
    assert "traces effacées" not in p.t_info.text()


def test_webcam_avec_ou_sans_alerte(privacy_page, app, monkeypatch):
    from malryx import privacy
    rows = [{"app": "C:\\Zoom.exe", "name": "Zoom.exe", "in_use": True, "last": None}]
    monkeypatch.setattr(privacy, "device_access", lambda dev: rows)
    p = privacy_page
    p._load_devices()
    p.cam.selectRow(0); p._allow(p.cam)
    assert app.settings["camera_allowed"] == ["Zoom.exe"] and p.cam.item(0, 2).text() == "EN COURS · sans alerte"
    p._allow(p.cam)                         # la ligne est restée choisie
    assert app.settings["camera_allowed"] == [] and p.cam.item(0, 2).text() == "EN COURS"


# ---------------------------------------------------------------- processus
@pytest.fixture
def tools(app, dialogs):
    from malryx.gui.pages_tools import ToolsPage
    return ToolsPage(app)


@pytest.fixture
def program(tmp_path):
    procs = []

    def start(name):
        src, args = ((os.path.join(os.environ["SystemRoot"], "System32", "PING.EXE"), ["-n", "60", "127.0.0.1"]) if os.name == "nt"
                     else (shutil.which("sleep"), ["60"]))
        exe = tmp_path / (name + (".exe" if os.name == "nt" else ""))
        shutil.copy(os.path.realpath(src), exe)
        p = subprocess.Popen([str(exe), *args], stdout=subprocess.DEVNULL)
        procs.append(p)
        return str(exe), p
    yield start
    for p in procs:
        p.kill(); p.wait()


def rows(table):
    return {d["pid"]: r for r, d in table.all_data()}


def test_arreter_un_processus(tools, qapp, program, dialogs):
    exe, p = program("a_arreter")
    exe2, p2 = program("a_garder")
    tools._load_procs()
    assert spin(qapp, lambda: p.pid in rows(tools.p_table) and p2.pid in rows(tools.p_table))
    tools.p_table.selectRow(rows(tools.p_table)[p.pid])
    tools._load_procs()                                     # l'actualisation ne perd plus la sélection
    spin(qapp, lambda: not tools._plw.isRunning()); spin(qapp, seconds=0.1)
    assert [d["pid"] for _, d in tools.p_table.selected_data()] == [p.pid]
    tools._kill()
    assert os.path.basename(exe) in dialogs.last
    assert spin(qapp, lambda: p.poll() is not None) and p2.poll() is None


def test_processus_vitaux_jamais_arretes(tools, qapp, dialogs, monkeypatch):
    killed = []
    monkeypatch.setattr(winsys, "kill_pid", lambda *a: killed.append(a))
    win = os.environ.get("SystemRoot", r"C:\Windows")
    procs = [{"pid": 4, "name": "System", "exe": "", "user": "", "mem": 1, "born": 0},
             {"pid": 600, "name": "csrss.exe", "exe": win + os.sep + "csrss.exe", "user": "", "mem": 1, "born": 0},
             {"pid": os.getpid(), "name": "Malryx.exe", "exe": "/x/Malryx.exe", "user": "", "mem": 1, "born": 0}]
    tools._procs_loaded(procs)
    tools.p_table.selectAll(); tools._kill()
    assert not killed and "Windows a besoin" in dialogs.last
    assert not winsys.is_vital({"pid": 7, "name": "svchost.exe", "exe": "/home/x/svchost.exe"})     # faux svchost d'un malware


def test_numero_de_processus_reutilise(program):
    exe, p = program("nouveau")
    assert winsys.kill_pid(p.pid, born=psutil.Process(p.pid).create_time() - 60) and p.poll() is None
    assert winsys.kill_pid(p.pid, born=psutil.Process(p.pid).create_time())


def test_analyse_des_processus(tools, app, qapp, program, monkeypatch):
    exe, p = program("virus_actif")
    monkeypatch.setattr(app.engine, "scan_file", lambda f, **k: {"path": f, "verdict": MALWARE if f == exe else "OK", "reasons": ["essai"],
                                                                 "score": 100, "threat": "Essai", "sha256": None})
    tools._load_procs()
    assert spin(qapp, lambda: p.pid in rows(tools.p_table))
    tools._scan_procs()
    assert spin(qapp, lambda: tools.p_scan.isEnabled())
    r = rows(tools.p_table)[p.pid]
    assert tools.p_table.item(r, 5).text() == MALWARE and len(app.threats) == 1 and ("show_threats",) in app.calls
    tools._load_procs()                                     # verdicts gardés après une actualisation
    spin(qapp, lambda: not tools._plw.isRunning()); spin(qapp, seconds=0.1)
    assert tools.p_table.item(rows(tools.p_table)[p.pid], 5).text() == MALWARE


# ---------------------------------------------------------------- performances
def test_exceptions_du_mode_veille(app, dialogs, qapp):
    """« Ne jamais endormir » était sans retour : aucun moyen de retirer une application de cette liste."""
    from malryx.gui.pages_performance import PerformancePage

    class Sleep:
        def candidates(self):
            return [{"name": "Jeu.exe", "exe": "/x/Jeu.exe", "pids": [1], "mem": 5e8}]

        def sleeping_apps(self):
            return []
    app.sleep_mgr = Sleep()
    p = PerformancePage(app)
    p._refresh_sleep()
    assert spin(qapp, lambda: p.sl_cand.rowCount() == 1) and p.sl_never.isHidden()
    p.sl_cand.selectRow(0); p._whitelist()
    assert app.settings["sleep_whitelist"][-1] == "Jeu.exe"
    assert spin(qapp, lambda: not p.sl_never.isHidden())
    dialogs.picked = ["Jeu.exe"]; p._never()
    assert "Jeu.exe" not in app.settings["sleep_whitelist"]
    spin(qapp, lambda: not p._slw.isRunning())


def test_logiciels_a_mettre_a_jour(app, dialogs, qapp, monkeypatch):
    from malryx import performance
    from malryx.gui.pages_performance import PerformancePage
    monkeypatch.setattr(performance, "update_software", lambda i: (i == "A", "à jour" if i == "A" else "ce logiciel est ouvert"))
    p = PerformancePage(app)
    p._upd_list([{"name": n, "id": i, "version": "1", "available": "2", "priority": "Normale"} for n, i in (("Un", "A"), ("Deux", "B"), ("Trois", None))])
    p._upd_go()
    assert not p.u_an.isEnabled()
    assert spin(qapp, lambda: p.u_an.isEnabled())
    assert [p.u_table.item(r, 5).text() for r in range(3)] == ["À jour", "Échec : ce logiciel est ouvert", "À faire depuis le logiciel"]
    assert [p.u_table.item(r, 0).checkState() for r in range(2)] == [Qt.Unchecked, Qt.Checked]
