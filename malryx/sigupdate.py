"""Mises à jour des signatures, avec plusieurs chemins indépendants :

1. ClamAV officiel (freshclam) ;
2. si freshclam échoue (DNS, 403/429 du CDN…) : miroir Malryx sur GitHub Releases, publié chaque jour
   par .github/workflows/signatures.yml (bases ClamAV via cvdupdate + base de hashes + YARA Forge) ;
3. tous les téléchargements basculent automatiquement en DNS-over-HTTPS si le DNS local ne répond pas.

Intégrité : chaque fichier du miroir est vérifié par SHA-256 (manifest.json). Les bases ClamAV portent en
plus la signature numérique de Cisco-Talos, vérifiée par clamd au chargement.
"""
import json
import os
import threading
import time
from pathlib import Path

from . import netfetch, packs
from .engine import signatures_dir

RELEASE_TAG = "signatures"
BIG = 20 * 1024 * 1024
OWN = ("malryx-hashes.bin", "yara-forge-core.zip", "web-blocklist.txt")


def mirror_base(repo):
    return f"https://github.com/{repo}/releases/download/{RELEASE_TAG}"


def cvd_version(path):
    """Version d'une base ClamAV lue dans l'en-tête CVD/CLD (ClamAV-VDB:date:version:...)."""
    try:
        with open(path, "rb") as f:
            return int(f.read(512).decode("ascii", "ignore").split(":")[2])
    except (OSError, ValueError, IndexError):
        return 0


def update_from_mirror(repo, clam_db_dir, progress=lambda m: None, want_clamav=True, max_size=None):
    """Télécharge depuis le miroir GitHub ce qui est plus récent que l'installation locale."""
    base = mirror_base(repo)
    progress("Lecture du manifeste du miroir Malryx…")
    with netfetch.open_url(f"{base}/manifest.json") as r:
        raw = r.read()
    signature = None
    if packs.public_key():          # même exigence que les packs hors ligne : manifeste signé Ed25519
        with netfetch.open_url(f"{base}/manifest.sig") as r:
            signature = r.read()
    packs.verify(raw, signature)
    man = json.loads(raw)
    files, local = man.get("files") or {}, packs.installed_manifest().get("files") or {}
    changed, sig, db = [], signatures_dir(), Path(clam_db_dir)

    def get(name, dest):
        """Faux si le téléchargement est remis à plus tard (connexion limitée)."""
        info = files[name]
        if max_size and info["size"] > max_size:
            progress(f"{name} ({info['size'] / 1e6:.0f} Mo) reporté : connexion limitée")
            return False
        progress(f"Téléchargement de {name} ({info['size'] / 1e6:.0f} Mo)…")
        tmp = Path(f"{dest}.new")
        try:
            netfetch.download(f"{base}/{name}", tmp, progress=lambda m: progress(f"{name} : {m}"))
            with open(tmp, "rb") as f:
                if packs.sha256(f) != info["sha256"]:
                    raise ValueError(f"{name} : empreinte SHA-256 incorrecte, fichier rejeté")
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)
        changed.append(name)
        return True

    done = dict(files)
    for name in OWN:
        if name not in files or (sig / name).exists() and files[name]["sha256"] == (local.get(name) or {}).get("sha256"):
            continue
        if not get(name, sig / name):       # le manifeste local garde l'ancienne empreinte : le fichier sera demandé la prochaine fois
            done[name] = local.get(name) or {"sha256": None, "size": 0}
        elif name.endswith(".zip"):
            packs.unpack_rules(sig / name, sig / "yara")
    for name in packs.CLAM_FILES[:3] if want_clamav else ():
        if name in files and files[name].get("version", 0) > max(cvd_version(db / name), cvd_version(packs.other_form(db, name))):
            if get(name, db / name):
                packs.other_form(db, name).unlink(missing_ok=True)      # l'ancienne version incrémentale est remplacée
    tmp = sig / "manifest.json.new"
    tmp.write_bytes(raw if done == files else json.dumps({**man, "files": done}, indent=2).encode("utf-8"))
    os.replace(tmp, sig / "manifest.json")
    if signature and done == files:
        (sig / "manifest.sig").write_bytes(signature)
    else:
        (sig / "manifest.sig").unlink(missing_ok=True)
    return changed


_BUSY = threading.Lock()
_LAST = (0.0, None)


def update_all(clamav, settings, progress=lambda m: None):
    """Chaîne complète. Renvoie (succès, résumé). Une seule mise à jour à la fois : une analyse lancée pendant la mise à jour
    quotidienne en attend la fin au lieu de tout télécharger une seconde fois."""
    global _LAST
    if settings["offline"]:
        return False, "hors ligne : aucune connexion autorisée (Wi-Fi) – importez un pack de signatures ou connectez-vous au Wi-Fi"
    start = time.monotonic()
    while not _BUSY.acquire(timeout=0.5):
        progress("Une mise à jour des signatures est déjà en cours…")
    try:
        if _LAST[1] and _LAST[0] > start:           # terminée pendant l'attente
            return _LAST[1]
        res = _update(clamav, settings, progress)
        _LAST = (time.monotonic(), res)
        return res
    finally:
        _BUSY.release()


def _update(clamav, settings, progress):
    notes, ok_any = [], False
    clam_ok = False
    if settings["clamav"] and clamav.freshclam:
        progress("Mise à jour ClamAV (serveurs officiels)…")
        try:
            clam_ok, out = clamav.update(on_line=progress)
            notes.append("ClamAV officiel : " + ("à jour" if clam_ok else "échec"))
            if not clam_ok:
                notes.append(out.splitlines()[-1] if out else "")
        except Exception as e:
            notes.append(f"ClamAV officiel : {e}")
    repo = settings.get("mirror_repo") or ""
    if repo:
        try:
            limit = BIG if settings["metered"] and settings["metered_saver"] else None
            changed = update_from_mirror(repo, clamav.db_dir, progress, want_clamav=settings["clamav"] and not clam_ok,
                                         max_size=limit)
            ok_any = True
            notes.append("Miroir Malryx : " + (", ".join(changed) if changed else "déjà à jour"))
            if any(c.endswith(".cvd") for c in changed):
                clam_ok = True
        except Exception as e:
            notes.append(f"Miroir Malryx : {e}")
    if clam_ok or ok_any:
        refresh_web(settings)
    return (clam_ok or ok_any), " · ".join(n for n in notes if n)


def refresh_web(settings):
    """Protection Web active : la nouvelle liste est appliquée tout de suite si Malryx en a le droit (administrateur)."""
    from . import webprotect
    try:
        if settings["web_protection"] and webprotect.is_enabled() and webprotect.outdated():
            webprotect.apply(True)
    except (OSError, ValueError):
        pass
