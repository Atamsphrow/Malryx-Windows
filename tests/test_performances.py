"""Mode veille des applications (vrais processus), mises à jour des logiciels, santé du disque."""
import json
import os
import shutil
import subprocess
import time

import psutil
import pytest

from malryx import netfetch, performance
from malryx.performance import SleepManager


@pytest.fixture
def sleeper(settings, monkeypatch, tmp_path):
    monkeypatch.setattr(performance, "HEAVY", 0)
    monkeypatch.setattr(performance, "_window_pid", lambda: None)
    real, mine = SleepManager.candidates, os.path.normcase(str(tmp_path))
    # seulement les fausses applications de ce test : jamais les vrais programmes de la machine
    monkeypatch.setattr(SleepManager, "candidates", lambda self, measure=False: [
        a for a in real(self, measure) if os.path.normcase(a["exe"]).startswith(mine)])
    events = []
    m = SleepManager(settings, lambda k, d: events.append((k, d)))
    m.events = events
    yield m
    m.stop()


@pytest.fixture
def app(tmp_path):
    """Lance une fausse application (copie d'un petit programme du système) en plusieurs processus."""
    procs = []

    def start(name, n=2):
        src, args = ((os.path.join(os.environ["SystemRoot"], "System32", "PING.EXE"), ["-n", "60", "127.0.0.1"]) if os.name == "nt"
                     else (shutil.which("sleep"), ["60"]))
        exe = tmp_path / (name + (".exe" if os.name == "nt" else ""))
        if not exe.exists():
            shutil.copy(os.path.realpath(src), exe)
        mine = [psutil.Process(subprocess.Popen([str(exe), *args], stdout=subprocess.DEVNULL).pid) for _ in range(n)]
        procs.extend(mine)
        time.sleep(0.3)
        return str(exe), mine
    yield start
    for p in procs:
        try:
            p.resume()
        except psutil.Error:
            pass
        p.kill()


def frozen(p):
    """Le programme est-il suspendu ? Sous Windows : chaque fil l'est (SuspendThread renvoie le nombre de suspensions)."""
    if os.name != "nt":
        return p.status() == psutil.STATUS_STOPPED
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32")
    k.OpenThread.restype = wintypes.HANDLE
    counts = []
    for t in p.threads():
        h = wintypes.HANDLE(k.OpenThread(0x0002, False, t.id))
        if h:
            counts.append(k.SuspendThread(h)); k.ResumeThread(h); k.CloseHandle(h)
    return bool(counts) and all(counts)


def until(cond, seconds=8):
    end = time.time() + seconds
    while time.time() < end and not cond():
        time.sleep(0.05)
    return cond()


def find(m, exe):
    return next((a for a in m.candidates() if os.path.normcase(a["exe"]) == os.path.normcase(exe)), None)


def test_application_en_cours_d_utilisation_jamais_endormie(sleeper, app, monkeypatch):
    """Seul le processus de la fenêtre était épargné : les onglets du navigateur utilisé pouvaient être figés."""
    exe, procs = app("navigateur")
    assert len(find(sleeper, exe)["pids"]) == 2
    stale = find(sleeper, exe)
    monkeypatch.setattr(performance, "_window_pid", lambda: procs[0].pid)
    assert find(sleeper, exe) is None
    assert sleeper.sleep_app(stale) == 0 and not any(map(frozen, procs))


def test_reveil_complet_en_revenant_sur_la_fenetre(sleeper, app, monkeypatch):
    """La fenêtre appartenait à un petit processus jamais endormi : cliquer dessus ne réveillait pas les autres."""
    exe, procs = app("messagerie", 3)
    sleeper.start()
    a = find(sleeper, exe)
    a["pids"] = a["pids"][1:]                       # la fenêtre est celle du premier processus, resté éveillé
    awake = next(p for p in procs if p.pid not in a["pids"])
    assert sleeper.sleep_app(a) == 2 and until(lambda: sum(map(frozen, procs)) == 2, 2)
    time.sleep(1.2)
    assert sum(map(frozen, procs)) == 2
    monkeypatch.setattr(performance, "_window_pid", lambda: awake.pid)
    assert until(lambda: not any(map(frozen, procs)), 3) and until(lambda: sleeper.events, 1)
    assert ("sleep_wake", a["name"]) in sleeper.events and not sleeper.sleeping


def test_endormie_deux_fois_reveillee_une_fois(sleeper, app):
    exe, procs = app("double")
    a = find(sleeper, exe)
    assert sleeper.sleep_app(a) == 2 and sleeper.sleep_app(a) == 0
    sleeper.wake(name=a["name"])
    assert not any(map(frozen, procs))


def test_malryx_arrete_brutalement(sleeper, app, settings):
    """Les applications endormies restaient figées pour toujours."""
    exe, procs = app("oubliée")
    assert sleeper.sleep_app(find(sleeper, exe)) == 2
    sleeper.sleeping = {}                           # Malryx tué : il n'a rien pu réveiller
    again = SleepManager(settings, lambda k, d: None)
    again.start()
    again.stop()
    assert not any(map(frozen, procs)) and not again.file.exists()


def test_numero_repris_par_un_autre_programme(sleeper, app):
    exe, procs = app("ancienne", 1)
    other, others = app("autre", 1)
    a = {**find(sleeper, exe), "pids": [others[0].pid]}
    assert sleeper.sleep_app(a) == 0 and not frozen(others[0])


def test_mise_en_veille_automatique(sleeper, app, settings):
    exe, procs = app("inactive")
    settings["sleep_minutes"] = 0
    settings["sleep_whitelist"] = [os.path.basename(app("protégée", 1)[0])]
    assert until(lambda: sleeper._auto() or all(map(frozen, procs)))
    assert not any(i["name"].startswith("prot") for i in sleeper.sleeping.values())


# ---------------------------------------------------------------- winget
TABLE = """   -
   \\

Nom                                Identifiant                              Version      Disponible   Source
-------------------------------------------------------------------------------------------------------------
Mozilla Firefox (x64 fr)           Mozilla.Firefox.fr                       140.0        146.0.1      winget
Microsoft Visual Studio Build Too… Microsoft.VisualStudio.2022.BuildTools.… 17.9         17.14        winget
Digital Clock                      DigitalClock                             1.0          2.0          winget
Outil sans version                 Outil.X                                  1.0          Inconnu      winget
4 mises à niveau disponibles.
"""


@pytest.fixture
def winget(monkeypatch):
    calls = []
    monkeypatch.setattr(netfetch, "OFFLINE", False)
    monkeypatch.setattr(performance, "_winget", lambda: "winget")

    def run(cmd, **kw):
        calls.append(cmd)
        code, out = 0, TABLE
        if cmd[1] == "export":
            with open(cmd[3], "w", encoding="utf-8") as f:
                json.dump({"Sources": [{"Packages": [{"PackageIdentifier": x} for x in winget.known]}]}, f)
        elif "--id" in cmd:
            code, out = winget.code, "…\nLe programme d'installation a échoué"
        return subprocess.CompletedProcess(cmd, code, out)
    winget.known, winget.code, winget.calls = ["Microsoft.VisualStudio.2022.BuildTools.Preview", "Mozilla.Firefox.fr"], 0, calls
    monkeypatch.setattr(performance.subprocess, "run", run)
    return winget


def test_identifiants_coupes_par_winget(winget):
    """« Microsoft.VisualStudio… » : winget coupe les noms trop longs, la mise à jour échouait toujours."""
    apps = {a["name"]: a for a in performance.outdated_software()}
    assert len(apps) == 3
    assert apps["Microsoft Visual Studio Build Too…"]["id"] == "Microsoft.VisualStudio.2022.BuildTools.Preview"
    assert apps["Mozilla Firefox (x64 fr)"]["priority"] == "Sécurité"
    assert apps["Digital Clock"]["priority"] == "Normale"           # « Digital » contient « git »


def test_identifiant_introuvable(winget):
    winget.known = []
    app = next(a for a in performance.outdated_software() if "Visual" in a["name"])
    assert app["id"] is None
    ok, why = performance.update_software(app["id"])
    assert not ok and "trop long" in why


@pytest.mark.parametrize("code, ok, text", [
    (0, True, "échoué"), (0x8A150101, False, "fermez-le"), (0x8A150101 - 2 ** 32, False, "fermez-le"),
    (0x8A150109, True, "redémarrez"), (1603, False, "échoué")])
def test_reponse_de_winget(winget, code, ok, text):
    winget.code = code
    got = performance.update_software("Mozilla.Firefox.fr")
    assert got[0] is ok and text in got[1]


def test_winget_qui_ne_finit_pas(winget, monkeypatch):
    def never(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)
    monkeypatch.setattr(performance.subprocess, "run", never)
    assert performance.update_software("X")[0] is False
    with pytest.raises(RuntimeError, match="ne répond pas"):
        performance.outdated_software()


def test_alertes_du_disque(monkeypatch):
    """Une clé USB (état inconnu de Windows) était annoncée comme un disque en train de mourir."""
    disks = [{"Name": "Clé", "Health": "Unknown"}, {"Name": "Bon", "Health": "Healthy", "ReadErr": 0, "WriteErr": None},
             {"Name": "Mort", "Health": "Unhealthy"}, {"Name": "Abîmé", "Health": "Healthy", "ReadErr": 3}]
    monkeypatch.setattr(performance, "IS_WIN", True)
    monkeypatch.setattr(performance.winsys, "_ps_json", lambda *a, **k: disks)
    h = performance.health()
    bad = [m for _, m in h["alerts"] if m.startswith("Disque ") and "presque plein" not in m]
    assert len(bad) == 2 and "Mort" in bad[0] and "Abîmé" in bad[1]
    assert [d["state"] for d in h["disks"]] == ["Inconnu", "Bon", "Défaillant", "Bon"]
