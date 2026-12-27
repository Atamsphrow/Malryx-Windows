"""« Analyser mon PC » : un seul passage qui regroupe menaces, sécurité, espace, performances et
confidentialité, et ne compte que des problèmes réels, chacun avec sa correction."""
import os
import sys
from datetime import datetime

from . import audit, cleaner, crashlog, packs, performance, privacy, winsys
from .engine import MALWARE, SUSPECT, registry_result
from .paths import Stopped

CATEGORIES = ["Sécurité", "Performances", "Espace disque", "Confidentialité"]


def problem(cat, title, detail, severity, fix=None, auto=False, data=None, gain=None):
    return {"category": cat, "title": title, "detail": detail, "severity": severity, "fix": fix,
            "auto": auto, "data": data, "gain": gain}


# ---------------------------------------------------------------------------- étapes : chacune renvoie ses problèmes
def _threats(app, cancel):
    """Rapide : processus actifs, démarrage, registre."""
    s, seen, found = app.settings, set(), []
    exes = list(winsys.running_executables()) + [i["exe"] for i in winsys.all_startup_items(include_tasks=False) if i.get("exe")]
    for exe in exes:
        if cancel():
            raise Stopped
        key = os.path.normcase(exe)
        if key in seen or s.is_excluded(exe) or not os.path.exists(exe):
            continue
        seen.add(key)
        r = app.engine.scan_file(exe)
        if r["verdict"] in (MALWARE, SUSPECT):
            found.append(r)
    found += [r for r in map(registry_result, winsys.registry_findings()) if not s.is_excluded(r["path"])]
    out = []
    bad = [t for t in found if t["verdict"] == MALWARE]
    if bad:
        out.append(problem("Sécurité", f"{len(bad)} menace(s) active(s)", "Programmes malveillants en mémoire ou au démarrage",
                           "bad", "threats", True, bad))
    sus = [t for t in found if t["verdict"] == SUSPECT]
    if sus:
        out.append(problem("Sécurité", f"{len(sus)} élément(s) suspect(s)", "À vérifier : " + ", ".join(
            (t.get("path") or "")[-40:] for t in sus[:2]), "warn", "review_threats", False, sus))
    if not s["realtime"]:
        out.append(problem("Sécurité", "Protection en temps réel désactivée", "Votre PC n'est pas surveillé",
                           "bad", "realtime", True))
    return out


def _windows(app, cancel):
    return [problem("Sécurité", c["name"], c["detail"], c["status"], "audit", False, c) for c in audit.run(None, None)
            if c["status"] != "ok" and c["name"] not in ("Détournements du registre", "Droits de Malryx")]


def _junk(app, cancel):
    """La Corbeille et l'ancien Windows sont montrés à part : « Tout corriger » ne vide jamais ce que l'utilisateur
    pourrait encore vouloir récupérer."""
    cats = [c for c in cleaner.analyse(deep=True) if c["size"] > 0 and "Windows Update" not in c["name"]]
    junk = [c for c in cats if c["name"] not in cleaner.PERSONAL]
    out, total = [], sum(c["size"] for c in junk)
    if total > 100e6:
        out.append(problem("Espace disque", f"{cleaner.human(total)} de fichiers inutiles",
                           ", ".join(c["name"] for c in sorted(junk, key=lambda c: -c["size"])[:3]),
                           "warn" if total < 5e9 else "bad", "junk", True, [c["name"] for c in junk], total))
    for c in cats:
        if c["name"] in cleaner.PERSONAL and c["size"] > 500e6:
            out.append(problem("Espace disque", f"{c['name']} : {cleaner.human(c['size'])}",
                               "À vider vous-même : son contenu ne pourra plus être récupéré ensuite", "warn", "cleanup", False,
                               gain=c["size"]))
    return out


def _traces(app, cancel):
    kinds = ["Historique", "Cache", "Sessions"] + (["Cookies"] if app.settings["traces_cookies"] else [])
    traces = []
    for b in privacy.browser_traces():
        size = sum(v for k, v in b["items"].items() if k in kinds)
        if size > 20e6:
            traces.append((b["browser"], size, b["running"]))
    if not traces:
        return []
    tot = sum(t[1] for t in traces)
    return [problem("Confidentialité", f"Traces de navigation ({cleaner.human(tot)})",
                    ", ".join(t[0] for t in traces) + (" · fermez les navigateurs ouverts" if any(t[2] for t in traces) else ""),
                    "warn", "traces", True, {"browsers": [t[0] for t in traces], "kinds": kinds}, tot)]


def _telemetry(app, cancel):
    todo = [t for t in privacy.tweak_states() if t["available"] and not t["applied"]]
    if not todo:
        return []
    return [problem("Confidentialité", f"{len(todo)} réglage(s) de télémétrie et publicité actifs",
                    ", ".join(t["title"] for t in todo[:3]), "warn", "telemetry", True, [t["id"] for t in todo])]


def _software(app, cancel):
    out = []
    age = packs.age_days()
    if age is not None and age > 30:
        out.append(problem("Sécurité", f"Signatures anciennes ({age} jours)",
                           "Réglages → Mettre à jour, ou importez un pack récent (clé USB)", "bad" if age > 90 else "warn",
                           "signatures", False))
    apps = [] if app.settings["offline"] else (performance.outdated_software() or [])
    crit = [a for a in apps if a["priority"] == "Sécurité"]
    if crit:
        out.append(problem("Sécurité", f"{len(crit)} logiciel(s) vulnérable(s) à mettre à jour",
                           ", ".join(a["name"] for a in crit[:3]), "bad", "updates", True, crit))
    other = [a for a in apps if a["priority"] != "Sécurité"]
    if other:
        out.append(problem("Performances", f"{len(other)} autre(s) logiciel(s) obsolète(s)",
                           ", ".join(a["name"] for a in other[:3]), "warn", "updates", True, other))
    return out


def _startup(app, cancel):
    items = performance.startup_impact([i for i in winsys.all_startup_items(include_tasks=False) if not i.get("disabled")])
    heavy = [i for i in items if i["impact"] == "Élevé"]
    if len(items) <= 8 and not heavy:
        return []
    return [problem("Performances", f"{len(items)} programmes au démarrage ({len(heavy)} à fort impact)",
                    ", ".join(i["name"] for i in heavy[:3]) or "Démarrage chargé", "warn", "startup", False, heavy)]


def _hungry(app, cancel):
    big = [c for c in (app.sleep_mgr.candidates() if getattr(app, "sleep_mgr", None) else []) if c["mem"] > 400e6]
    if not big:
        return []
    return [problem("Performances", f"{len(big)} application(s) gourmande(s) en arrière-plan",
                    f"{cleaner.human(sum(c['mem'] for c in big))} de mémoire vive : " + ", ".join(c["name"] for c in big[:3]),
                    "warn", "sleep", False, big)]


def _health(app, cancel):
    return [problem("Espace disque" if "presque plein" in msg else "Performances", msg.split(" : ")[0], msg, sev, "health", False)
            for sev, msg in performance.health()["alerts"]]


STEPS = [("Menaces", _threats), ("Sécurité de Windows", _windows), ("Fichiers inutiles", _junk), ("Navigation", _traces),
         ("Télémétrie", _telemetry), ("Logiciels obsolètes", _software), ("Démarrage", _startup),
         ("Applications gourmandes", _hungry), ("Santé du système", _health)]


def run(app, progress=lambda step, i, n: None, cancel=lambda: False):
    """Liste des problèmes, ou None si l'utilisateur a annulé (rien n'est alors enregistré).
    `app` donne accès au moteur, aux réglages, au mode veille…"""
    problems, n = [], len(STEPS)
    for i, (name, step) in enumerate(STEPS):
        if cancel():
            return None
        progress(name, i, n)
        try:
            problems += step(app, cancel)
        except Stopped:
            return None
        except Exception as e:          # une étape en panne n'empêche pas les autres, et l'utilisateur sait qu'elle manque
            crashlog.write_report(*sys.exc_info(), context=f"Analyse du PC, étape « {name} »")
            problems.append(problem("Sécurité" if i < 2 else "Performances", f"Étape non vérifiée : {name}",
                                    f"{type(e).__name__} : {e}", "warn", "logs", False))
    if cancel():
        return None
    progress("Terminé", n, n)
    app.settings["pcscan"] = {"last": datetime.now().isoformat(timespec="minutes"), "problems": len(problems)}
    order = {"bad": 0, "warn": 1}
    return sorted(problems, key=lambda p: (CATEGORIES.index(p["category"]), order.get(p["severity"], 2)))


# ---------------------------------------------------------------------------- corrections
def fix(app, p, progress=lambda m: None):
    """Corrige automatiquement un problème. Renvoie un texte de résultat ; lève une exception si tout n'est pas corrigé."""
    from . import history, treat
    k = p["fix"]
    if k == "threats":
        res = treat.neutralize(p["data"], progress)
        done = [t for t, action, _ in res if action]
        for t, action, _ in res:
            if action:
                history.add("Analyse du PC", t, action)
        app.close_threats(done, treated=True)
        fails = [why for _, action, why in res if action is None]
        if fails:
            raise RuntimeError(f"{len(done)}/{len(res)} neutralisée(s), {fails[0]}")
        return f"{len(done)} menace(s) neutralisée(s)"
    if k == "junk":
        freed, warn = cleaner.clean_all(p["data"], progress)
        return f"{cleaner.human(freed)} libérés" + (f" · {warn}" if warn else "")
    if k == "traces":
        freed, skipped = 0, []
        for b in p["data"]["browsers"]:
            try:
                freed += privacy.clean_browser(b, p["data"]["kinds"])
            except RuntimeError:
                skipped.append(b)
        if skipped and not freed:
            raise RuntimeError(f"fermez {', '.join(skipped)} et recommencez")
        return f"{cleaner.human(freed)} de traces effacées" + (f" · fermez {', '.join(skipped)} et recommencez" if skipped else "")
    if k == "telemetry":
        failed = privacy.apply_tweaks(p["data"], True, progress)
        n = len(p["data"]) - len(failed)
        if failed:
            raise RuntimeError(f"{n}/{len(p['data'])} réglage(s) appliqué(s), {next(iter(failed.values()))}")
        return f"{n} réglage(s) appliqué(s)"
    if k == "updates":
        ok, why = 0, ""
        for a in p["data"]:
            progress(f"Mise à jour de {a['name']}…")
            done, text = performance.update_software(a["id"])
            ok += bool(done)
            why = why if done else text
        if not ok:
            raise RuntimeError(f"aucune mise à jour installée ({why})")
        return f"{ok}/{len(p['data'])} logiciel(s) mis à jour"
    return ""
