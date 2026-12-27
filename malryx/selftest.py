"""Autodiagnostic de Malryx.

  Malryx.exe --diagnostic          rapport lisible enregistré sur le Bureau et ouvert dans le Bloc-notes
                                   (raccourci « Malryx – Diagnostic » dans le menu Démarrer)
  Malryx.exe --selftest rapport.json [--quick] [--require-clamav]
                                   test automatique complet, utilisé par le build GitHub sur un vrai Windows :
                                   code de sortie 0 = tout fonctionne, 1 = au moins un problème.
                                   --require-clamav : ClamAV DOIT démarrer et détecter le fichier de test EICAR,
                                   et toutes ses DLL (runtime Visual C++ compris) doivent être livrées avec lui.

Le test lance la vraie fenêtre, ouvre chaque page, appelle chaque fonction système en LECTURE SEULE
(registre, démarrage, Wi-Fi, SMART, pilote…), vérifie la détection, la quarantaine chiffrée et ClamAV.
"""
import datetime as _dt
import importlib
import json
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

from . import crashlog
from .paths import FROZEN, IS_WIN, VERSION, data_dir, find_tool, resource

MODULES = ["shiboken6", "PySide6.QtCore", "PySide6.QtGui", "PySide6.QtWidgets", "PySide6.QtSvg", "PySide6.QtNetwork",
           "yara", "cryptography.hazmat.primitives.ciphers.aead", "psutil", "watchdog.observers",
           "malryx.clamav", "malryx.pecheck", "malryx.elevate", "malryx.treat"]
FILES = ["VERSION", "hashes.txt", "rules/base.yar", "assets/malryx.ico", "assets/check.svg",
         "vendor/clamav/clamd.exe", "vendor/clamav/freshclam.exe", "vendor/clamav/libclamav.dll",
         "vendor/clamav-db/main.cvd", "vendor/clamav-db/daily.cvd", "vendor/adb/adb.exe",
         "signatures/malryx-hashes.bin", "signatures/manifest.json"]


def _serializable(o):
    if isinstance(o, dict):
        return {str(k): _serializable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple, set)):
        return [_serializable(v) for v in o]
    if isinstance(o, (str, int, float, bool)) or o is None:
        return o
    return str(o)


def _step(fn, *args, **kw):
    t0 = time.time()
    try:
        val = fn(*args, **kw)
        return {"ok": True, "seconds": round(time.time() - t0, 2), "result": _serializable(val)}
    except Exception as e:
        return {"ok": False, "seconds": round(time.time() - t0, 2), "error": f"{type(e).__name__}: {e}",
                "traceback": traceback.format_exc()}


def _short(v, n=300):
    s = json.dumps(_serializable(v), ensure_ascii=False)
    return s if len(s) <= n else s[:n] + "…"


# ---------------------------------------------------------------------------- vérifications
def check_files():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    out = {f: (base / f).exists() for f in FILES}
    if FROZEN and IS_WIN:
        plat = list(base.rglob("platforms/qwindows.dll"))
        out["Qt : platforms/qwindows.dll"] = bool(plat)
        out["python3x.dll"] = bool(list(base.glob("python3*.dll")))
    return out


def check_imports():
    res = {}
    for m in MODULES:
        try:
            mod = importlib.import_module(m)
            res[m] = f"ok {getattr(mod, '__version__', '')}".strip()
        except Exception as e:
            res[m] = f"ÉCHEC – {type(e).__name__}: {e}"
    return res


def check_binaries():
    from .winsys import run_text
    out = {}
    for name, sub, args in (("clamd", "clamav", ["--version"]), ("freshclam", "clamav", ["--version"]),
                            ("adb", "adb", ["version"])):
        exe = find_tool(name, sub) or (str(resource("vendor", sub, name + (".exe" if IS_WIN else "")))
                                       if resource("vendor", sub).exists() else None)
        if not exe or not os.path.exists(exe):
            out[name] = "absent"
            continue
        code, text = run_text([exe] + args, timeout=60)
        code &= 0xFFFFFFFF
        hint = {0xC0000135: " (DLL introuvable : Visual C++ Redistributable 2015-2022 x64 ?)",
                0xC000007B: " (DLL incompatible 32/64 bits)"}.get(code, "")
        out[name] = f"code {code:#x}{hint} – {text.strip().splitlines()[0][:120] if text.strip() else '(aucune sortie)'}"
    return out


def check_web_list():
    """Liste de la Protection Web livrée avec l'application : sans elle, la protection ne peut pas s'activer hors ligne."""
    from . import webprotect
    n = webprotect.embedded_count()
    if n < webprotect.MIN_DOMAINS and FROZEN:
        raise AssertionError(f"liste des sites malveillants absente ou incomplète ({n} domaines)")
    return n


def system_checks(app):
    """Chaque fonction système de Malryx, en lecture seule."""
    from . import audit, cleaner, diskspace, network, packs, performance, privacy, webprotect, winsys
    from .kernel import KernelClient
    calls = [
        ("winsys.is_admin", winsys.is_admin), ("winsys.risky_dirs", winsys.risky_dirs),
        ("winsys.autoruns", winsys.autoruns), ("winsys.startup_folder_items", winsys.startup_folder_items),
        ("winsys.scheduled_tasks", winsys.scheduled_tasks), ("winsys.registry_findings", winsys.registry_findings),
        ("winsys.removable_drives", winsys.removable_drives), ("winsys.process_list", lambda: len(winsys.process_list())),
        ("winsys.defender_status", winsys.defender_status),
        ("performance.startup_impact", lambda: len(performance.startup_impact(winsys.all_startup_items(include_tasks=False)))),
        ("performance.boot_info", performance.boot_info), ("performance.health", performance.health),
        ("performance.sleep_candidates", lambda: len(app.sleep_mgr.candidates())),
        ("cleaner.analyse", lambda: sum(c["size"] for c in cleaner.analyse(deep=False))),
        ("privacy.tweak_states", lambda: sum(t["applied"] for t in privacy.tweak_states())),
        ("privacy.device_access(webcam)", lambda: len(privacy.device_access("webcam"))),
        ("privacy.browser_traces", lambda: len(privacy.browser_traces())),
        ("network.wifi_status", network.wifi_status), ("network.any_connection", network.any_connection),
        ("kernel.driver_loaded", KernelClient.driver_loaded),
        ("Protection Web : liste embarquée", check_web_list),
        ("webprotect.is_enabled", webprotect.is_enabled), ("webprotect.domains", lambda: len(webprotect.domains())),
        ("webprotect.foreign_entries", lambda: len(webprotect.foreign_entries())),
        ("diskspace.installed_programs", lambda: len(diskspace.installed_programs())),
        ("packs.age_days", packs.age_days),
        ("audit.run", lambda: [(c["name"], c["status"]) for c in audit.run(app.settings, app.clamav)]),
    ]
    return {name: _step(fn) for name, fn in calls}


def functional_checks(app):
    """Détection par signature + quarantaine chiffrée (DPAPI sous Windows) + restauration intègre."""
    from . import quarantine
    work = data_dir("autotest")
    sample = work / f"echantillon-{os.getpid()}.bin"
    data = os.urandom(4096)
    sample.write_bytes(data)
    import hashlib
    sha = hashlib.sha256(data).hexdigest()
    app.engine.bad_hashes[sha] = "Malryx.Autotest"          # en mémoire uniquement
    res = app.engine.scan_file(sample)
    out = {"détection": res["verdict"]}
    if res["verdict"] != "MALVEILLANT":
        raise AssertionError(f"fichier de test non détecté : {res}")
    quarantine.quarantine(sample, res)
    out["en quarantaine"] = not sample.exists()
    restored = quarantine.restore(sha)
    out["restauré intact"] = restored.read_bytes() == data
    restored.unlink()
    app.engine.bad_hashes.pop(sha, None)
    if not out["restauré intact"]:
        raise AssertionError("la restauration ne redonne pas le fichier d'origine")
    out["règles YARA"] = app.engine.rule_count
    out["base de hashes"] = len(app.engine.hashdb)
    return out


def _pump(ms):
    from PySide6.QtCore import QEventLoop, QTimer
    loop = QEventLoop()
    QTimer.singleShot(ms, loop.quit)
    loop.exec()


# ---------------------------------------------------------------------------- autotest complet
def check_clamav_deps(strict):
    """DLL et architecture des binaires ClamAV livrés avec l'application."""
    from . import pecheck
    folder = resource("vendor", "clamav")
    if not folder.exists():
        if FROZEN:
            raise AssertionError("moteur ClamAV absent de l'application")
        return "non embarqué (exécution depuis les sources)"
    if not IS_WIN:
        return "non vérifiées (hors Windows)"
    res = pecheck.check_folder(folder, strict=strict)
    if not res["ok"]:
        raise AssertionError(pecheck.summary(res))
    return pecheck.summary(res)


def check_embedded_clamav_db(require):
    """Intégrité des bases ClamAV embarquées dans l'exe (MD5 de chaque .cvd comparé à son en-tête signé)."""
    from .clamav import check_cvd, cvd_header
    emb = resource("vendor", "clamav-db")
    files = sorted(emb.glob("*.cvd")) if emb.exists() else []
    if not files:
        if FROZEN and require:
            raise AssertionError("aucune base ClamAV embarquée dans l'application")
        return "aucune base embarquée" + ("" if FROZEN else " (exécution depuis les sources)")
    out = {}
    for f in files:
        bad = check_cvd(f)
        h = cvd_header(f) or {}
        out[f.name] = (f"ENDOMMAGÉE : {bad}" if bad else
                       f"intacte – version {h.get('version')}, {h.get('signatures')} signatures, {h.get('date')}")
    missing = [n for n in ("main.cvd", "daily.cvd") if n not in out]
    if any(v.startswith("ENDOMMAGÉE") for v in out.values()) or (require and missing):
        raise AssertionError(f"bases ClamAV embarquées : {out}" + (f" ; manquantes : {missing}" if missing else ""))
    return out


def run(qapp, report_path, quick=False, seconds=180, require_clamav=False):
    os.environ["MALRYX_SELFTEST"] = "1"
    rep = {"malryx": VERSION, "date": _dt.datetime.now().isoformat(timespec="seconds"), "frozen": FROZEN,
           "environnement": crashlog._env_summary(), "étapes": {}, "problèmes": []}
    rep["étapes"]["fichiers embarqués"] = _step(check_files)
    rep["étapes"]["modules"] = _step(check_imports)
    rep["étapes"]["exécutables"] = _step(check_binaries)
    rep["étapes"]["dépendances ClamAV"] = _step(check_clamav_deps, require_clamav)
    rep["étapes"]["bases ClamAV embarquées"] = _step(check_embedded_clamav_db, require_clamav)

    from .gui.main_window import MainWindow
    try:
        w = MainWindow(start_minimized=True)
    except Exception as e:
        rep["étapes"]["fenêtre principale"] = {"ok": False, "error": f"{type(e).__name__}: {e}",
                                              "traceback": traceback.format_exc()}
        return _finish(rep, report_path)
    w._ready = False                     # aucune fenêtre ne s'affiche pendant le test
    rep["étapes"]["fenêtre principale"] = {"ok": True}

    pages = {}
    for key in list(w.pages):
        r = _step(w.go, key)
        _pump(500)
        pages[key] = "ok" if r["ok"] and key not in w.page_errors else (w.page_errors.get(key) or r.get("traceback"))
    rep["étapes"]["pages"] = {"ok": all(v == "ok" for v in pages.values()), "result": pages}
    rep["étapes"]["fonctions système"] = _step(system_checks, w)
    rep["étapes"]["détection et quarantaine"] = _step(functional_checks, w)

    # initialisation en arrière-plan (installation des bases, démarrage de ClamAV)
    t0 = time.time()
    deadline = t0 + (25 if quick else seconds)
    while time.time() < deadline:
        _pump(1000)
        init_done = not w._init_worker.isRunning()
        clam_done = (not w.settings["clamav"]) or (w.clamav.state in ("prêt", "erreur", "indisponible") and not w.clamav.busy)
        if init_done and clam_done:
            break
    try:
        rep["étapes"]["ClamAV"] = _clamav_step(w, quick, require_clamav, time.time() - t0)
    except Exception as e:
        rep["étapes"]["ClamAV"] = {"ok": False, "error": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc()}
    rep["moteur"] = _serializable(w.engine.status())
    rep["réseau"] = _serializable(w.netmon.state)
    try:
        w.cleanup()
    except Exception:
        rep["problèmes"].append("Arrêt : " + traceback.format_exc(limit=3))
    return _finish(rep, report_path)


def _clamav_step(w, quick, require, waited):
    cl = w.clamav
    res = cl.report(strict=require)
    res["attente"] = f"{waited:.0f} s"
    embedded = resource("vendor", "clamav-db", "main.cvd").exists()
    res["bases embarquées"] = embedded
    ok = res["ok"]
    if not require:
        ok = ok or (quick and cl.state == "chargement") or (not embedded and cl.state == "indisponible")
    out = {"ok": ok, "result": res}
    if not ok:
        why = cl.last_error or ("le fichier de test EICAR n'est pas détecté" if cl.ready else f"état « {cl.state} » après {waited:.0f} s")
        out["error"] = f"ClamAV ne fonctionne pas : {why}"
    return out


def _finish(rep, report_path):
    for name, st in rep["étapes"].items():
        if isinstance(st, dict) and not st.get("ok", True):
            rep["problèmes"].append(f"{name} : {st.get('error') or _short(st.get('result'))}")
        if name == "fonctions système" and st.get("ok"):
            for fn, r in st["result"].items():
                if not r["ok"]:
                    rep["problèmes"].append(f"{fn} : {r['error']}")
        if name == "modules" and st.get("ok"):
            rep["problèmes"] += [f"module {m} : {v}" for m, v in st["result"].items() if v.startswith("ÉCHEC")]
    rep["exceptions"] = crashlog.ERRORS
    rep["problèmes"] += [f"{e['context']} : {e['type']}: {e['message']}" for e in crashlog.ERRORS]
    rep["ok"] = not rep["problèmes"]
    Path(report_path).parent.mkdir(parents=True, exist_ok=True)
    Path(report_path).write_text(json.dumps(_serializable(rep), indent=2, ensure_ascii=False), encoding="utf-8")
    return 0 if rep["ok"] else 1


# ---------------------------------------------------------------------------- diagnostic pour l'utilisateur
def _self_cmd(*args):
    if FROZEN:
        return [sys.executable, *args]
    return [sys.executable, str(Path(__file__).resolve().parent.parent / "main.py"), *args]


def _running_instance():
    try:
        from PySide6.QtNetwork import QLocalSocket
        from .gui.main_window import SERVER
        s = QLocalSocket()
        s.connectToServer(SERVER)
        ok = s.waitForConnected(300)
        s.abort()
        return ok
    except Exception:
        return False


def clamav_check(full=True, timeout=600):
    """Test complet de ClamAV sans l'interface : installe les composants embarqués si besoin, démarre clamd,
    vérifie la détection du fichier de test EICAR (en mémoire), puis arrête clamd."""
    from . import paths
    from .clamav import ClamAV
    steps = []
    c = ClamAV(log=steps.append)
    if full:
        c._kill_stale()
        try:
            paths.install_vendor(progress=steps.append)
        except Exception as e:
            steps.append(f"installation des composants embarqués : {type(e).__name__}: {e}")
        c.start(timeout=timeout)
    rep = c.report()
    if full:
        c.stop()
    if not rep.get("ok") and full:
        rep["conseil"] = c.advice()
    rep["déroulement"] = steps[-15:] or "-"
    return rep


def diagnostic(dest=None, open_report=True):
    lines = [f"DIAGNOSTIC MALRYX – {_dt.datetime.now():%d/%m/%Y %H:%M:%S}", crashlog._env_summary(), ""]
    if open_report and IS_WIN:      # pas de fenêtre pendant plusieurs minutes : on prévient l'utilisateur
        import ctypes
        import threading
        threading.Thread(target=lambda: ctypes.windll.user32.MessageBoxW(
            0, "Diagnostic en cours (2 à 6 minutes, ClamAV compris)…\n\nLe rapport s'ouvrira tout seul dans le "
               "Bloc-notes. Vous pouvez fermer ce message.", "Malryx – Diagnostic", 0x40 | 0x40000), daemon=True).start()

    def section(title, data):
        lines.append(f"== {title} ==")
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, dict):
                    lines.append(f"  {k} :")
                    lines.extend(f"      {a} : {b}" for a, b in v.items())
                elif isinstance(v, (list, tuple)):
                    lines.append(f"  {k} :")
                    lines.extend(f"      {x}" for x in v)
                else:
                    lines.append(f"  {k} : {v}")
        else:
            lines.append(f"  {data}")
        lines.append("")
    section("Fichiers embarqués", {k: ("présent" if v else "MANQUANT") for k, v in check_files().items()})
    section("Modules", check_imports())
    try:
        section("Exécutables", check_binaries())
    except Exception as e:
        section("Exécutables", f"erreur : {e}")

    running = _running_instance()
    try:
        rep = clamav_check(full=not running)
        head = ("FONCTIONNE ✔ (le fichier de test EICAR est détecté)" if rep.get("ok") else
                "non testé : Malryx est ouvert (fermez-le pour un test complet)" if running else "NE FONCTIONNE PAS ✖")
        section("ClamAV", {"résultat": head, **{k: v for k, v in rep.items() if k != "ok"}})
    except Exception:
        section("ClamAV", "erreur du test : " + traceback.format_exc(limit=4))

    # autotest complet dans un processus séparé : un plantage de Qt (plugin manquant) n'empêche pas le rapport
    if running:
        section("Autotest de l'application", "Malryx est déjà ouvert : fermez-le (icône de la zone de notification → Quitter) "
                                             "puis relancez le diagnostic pour un test complet.")
    else:
        rp = data_dir("journaux") / "autotest-diagnostic.json"
        try:
            rp.unlink()
        except OSError:
            pass
        t0 = time.time()
        try:
            proc = subprocess.run(_self_cmd("--selftest", str(rp), "--quick"), stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=300, creationflags=0x08000000 if IS_WIN else 0)
            code = proc.returncode & 0xFFFFFFFF
        except subprocess.TimeoutExpired:
            code = "délai dépassé (5 min)"
        if rp.exists():
            r = json.loads(rp.read_text(encoding="utf-8"))
            section("Autotest de l'application", {"résultat": "OK ✔" if r.get("ok") else "PROBLÈMES DÉTECTÉS",
                                                  "durée": f"{time.time() - t0:.0f} s", "code": code})
            if r.get("problèmes"):
                section("Problèmes", {str(i + 1): p for i, p in enumerate(r["problèmes"])})
            for name, st in r.get("étapes", {}).items():
                if isinstance(st, dict) and st.get("traceback"):
                    lines += [f"-- {name} --", st["traceback"]]
            for e in r.get("exceptions", []):
                lines += [f"-- {e['context']} --", e["traceback"]]
            lines.append("")
        else:
            section("Autotest de l'application", f"l'application s'est arrêtée brutalement (code {code}) : "
                                                 "voir les rapports de plantage ci-dessous")
    reports = sorted(data_dir("journaux").glob("plantage-*.txt"), reverse=True)[:3]
    for p in reports:
        lines += [f"== Rapport de plantage : {p.name} ==", p.read_text(encoding="utf-8", errors="replace"), ""]
    if not reports:
        section("Rapports de plantage", "aucun")

    text = "\n".join(str(l) for l in lines)
    if dest:
        out = Path(dest)
    else:
        from . import winsys
        folder = (winsys.user_dirs(("Desktop",)) or [data_dir("journaux")])[0]      # le vrai Bureau, même déplacé par OneDrive
        out = folder / f"Malryx-diagnostic-{_dt.datetime.now():%Y%m%d-%H%M}.txt"
    out.write_text(text, encoding="utf-8-sig")
    if open_report and IS_WIN:
        subprocess.Popen(["notepad.exe", str(out)])
    return 0
