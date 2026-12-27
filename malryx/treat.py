"""Traitement d'un lot de menaces : mise en quarantaine, réparation du registre, et droits administrateur si besoin.

Windows ne demande son autorisation qu'une seule fois pour tout le lot, et seulement si un élément la nécessite.
"""
import os

from . import elevate, quarantine, winsys

ABSENT = "déjà absent du disque"


def neutralize(items, progress=None):
    """Renvoie [(élément, action ou None, raison de l'échec)], dans l'ordre reçu."""
    done, why, files, regs = {}, {}, [], []
    can = elevate.available()
    for i, t in enumerate(items):
        if progress:
            progress(f"Traitement {i + 1}/{len(items)}…")
        reg = t.get("registry")
        try:
            if reg:
                winsys.fix_registry(reg)
                done[i] = "registre réparé"
            else:
                quarantine.check(t["path"])         # avant d'arrêter quoi que ce soit
                if gone(t["path"]):
                    done[i] = ABSENT
                    continue
                winsys.kill_process(t["path"])
                waiting = []
                quarantine.quarantine(t["path"], t, defer=waiting if can else None)
                if waiting:
                    files.append((i, waiting[0]))
                else:
                    done[i] = "mis en quarantaine"
        except (OSError, ValueError) as e:
            if reg and can and isinstance(e, PermissionError):
                regs.append(i)
            else:
                why[i] = quarantine.explain(e)
    if files or regs:
        if progress:
            progress("Autorisation administrateur demandée par Windows…")
        reason = "accès refusé, même en administrateur"
        try:
            elevate.run("threats", paths=[w["path"] for _, w in files], registry=[items[i]["registry"] for i in regs])
        except elevate.Cancelled:
            reason = "autorisation administrateur refusée"
        except OSError as e:
            reason = quarantine.explain(e)
        for i, w in files:
            if os.path.lexists(w["path"]):
                quarantine.discard(w)
                why[i] = reason
            else:
                done[i] = "mis en quarantaine"
        if regs:
            still = winsys.registry_findings()
            for i in regs:
                if any(same_finding(f, items[i]["registry"]) for f in still):
                    why[i] = reason
                else:
                    done[i] = "registre réparé"
    return [(t, done.get(i), why.get(i)) for i, t in enumerate(items)]


def gone(path):
    try:
        os.lstat(path)
        return False
    except FileNotFoundError:
        return True
    except OSError:                 # accès refusé, disque débranché… : ce n'est pas une preuve d'absence
        return False


def same_finding(a, b):
    return all(a.get(k) == b.get(k) for k in ("hive", "key", "value"))


def summary(results):
    """Texte de fin : ce qui est traité, puis chaque échec avec sa vraie raison."""
    ok = sum(a is not None for _, a, _ in results)
    msg = f"{ok} élément(s) traité(s)."
    fails = [(t, w) for t, a, w in results if a is None]
    if fails:
        msg += f"\n\n{len(fails)} élément(s) non traité(s) :"
        for t, w in fails[:6]:
            msg += f"\n• {os.path.basename(t.get('path') or '') or t.get('path')} : {w}"
        if len(fails) > 6:
            msg += f"\n… et {len(fails) - 6} autre(s)"
    return msg
