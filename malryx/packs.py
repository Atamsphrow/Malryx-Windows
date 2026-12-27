"""Packs de signatures hors ligne : mise à jour de Malryx sans Internet (clé USB, partage réseau…).

Un pack (malryx-signatures-AAAAMMJJ.zip) contient :
    manifest.json      liste des fichiers (SHA-256, taille, version), date de génération
    manifest.sig       signature Ed25519 du manifeste (clé privée détenue par le workflow GitHub)
    main.cvd daily.cvd bytecode.cvd   bases ClamAV (signées en plus par Cisco-Talos, vérifiées par clamd)
    malryx-hashes.bin  yara-forge-core.zip  web-blocklist.txt

Vérifications à l'import :
 1. signature Ed25519 du manifeste avec la clé publique embarquée dans Malryx (malryx/pack_pubkey.txt) ;
 2. SHA-256 de chaque fichier conforme au manifeste ;
 3. pack plus récent que les signatures installées (pas de retour en arrière silencieux).
Un pack non signé n'est accepté que si Malryx n'a pas de clé publique configurée, et après confirmation.
"""
import base64
import hashlib
import json
import os
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .paths import data_dir, keep_only, resource

PACK_GLOB = "malryx-signatures*.zip"
CLAM_FILES = ("main.cvd", "daily.cvd", "bytecode.cvd", "main.cld", "daily.cld", "bytecode.cld")
OWN_FILES = ("malryx-hashes.bin", "yara-forge-core.zip", "web-blocklist.txt")
KNOWN = CLAM_FILES + OWN_FILES          # rien d'autre n'est installé, quel que soit le nom écrit dans le pack


class PackError(Exception):
    pass


def public_key():
    p = resource("malryx", "pack_pubkey.txt")
    if not p.exists():
        p = Path(__file__).resolve().parent / "pack_pubkey.txt"
    try:
        raw = p.read_text(encoding="utf-8").strip()
        return base64.b64decode(raw) if raw else None
    except (OSError, ValueError):
        return None


def installed_manifest():
    try:
        man = json.loads((data_dir("signatures") / "manifest.json").read_text(encoding="utf-8"))
        return man if isinstance(man, dict) else {}
    except (OSError, ValueError):
        return {}


def _date(man):
    try:
        return datetime.fromisoformat(man["generated"].replace("Z", "+00:00")).replace(tzinfo=None)
    except (KeyError, ValueError, AttributeError):
        return None


_dated = (None, None)


def installed_date():
    """Date des signatures installées ; relue seulement si le manifeste a changé (affichée toutes les 3 secondes)."""
    global _dated
    try:
        stamp = os.stat(data_dir("signatures") / "manifest.json").st_mtime_ns
    except OSError:
        return None
    if _dated[0] != stamp:
        _dated = stamp, _date(installed_manifest())
    return _dated[1]


def age_days():
    d = installed_date()
    return None if d is None else max(0, (datetime.now() - d).days)


def sha256(f):
    h = hashlib.sha256()
    for c in iter(lambda: f.read(1 << 20), b""):
        h.update(c)
    return h.hexdigest()


def verify(raw, signature):
    """Signature Ed25519 du manifeste. Lève PackError si elle manque ou ne correspond pas (clé publique configurée)."""
    pub = public_key()
    if not pub:
        return False
    if signature is None:
        raise PackError("pack NON signé : refusé (cette version de Malryx exige des packs signés)")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(base64.b64decode(signature), raw)
    except (InvalidSignature, ValueError):
        raise PackError("signature du pack INVALIDE : fichier modifié ou contrefait, refusé")
    return True


def inspect(path, progress=lambda m: None):
    """Lit et vérifie un pack sans rien installer. Renvoie un dict d'informations ; lève PackError sinon.
    Relit tout le pack (300 Mo) : à appeler depuis un fil secondaire."""
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "manifest.json" not in names:
                raise PackError("ce fichier n'est pas un pack de signatures Malryx (manifest.json absent)")
            raw = z.read("manifest.json")
            man = json.loads(raw)
            signed = verify(raw, z.read("manifest.sig") if "manifest.sig" in names else None)
            files = [n for n in man["files"] if n in KNOWN]
            if not files:
                raise PackError("ce pack ne contient aucune signature utilisable par cette version de Malryx")
            for name in files:
                progress(f"Vérification de {name}…")
                if name not in names:
                    raise PackError(f"fichier manquant dans le pack : {name}")
                with z.open(name) as f:
                    if sha256(f) != man["files"][name]["sha256"]:
                        raise PackError(f"{name} : empreinte SHA-256 incorrecte, pack corrompu")
        size = os.path.getsize(path)
    except (zipfile.BadZipFile, OSError, ValueError, KeyError, TypeError, AttributeError, NotImplementedError, RuntimeError) as e:
        raise PackError(f"pack illisible ou incomplet ({e})")
    date, cur = _date(man), installed_date()
    return {"path": str(path), "manifest": man, "signed": signed, "unsigned_allowed": not signed,
            "date": date, "newer": cur is None or (date is not None and date > cur), "size": size, "files": files}


def _put(dest, src):
    """Écrit `src` (fichier ouvert) à la place de `dest`, seulement une fois complet."""
    tmp = Path(f"{dest}.new")
    try:
        with open(tmp, "wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


def unpack_rules(archive, ydir):
    """Règles YARA Forge, remplacées une par une : une règle ouverte par une analyse n'interrompt plus la mise à jour."""
    ydir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as z:
        rules = {ydir / Path(m).name: m for m in z.namelist() if m.endswith((".yar", ".yara"))}
        for dest, m in rules.items():
            with z.open(m) as src:
                _put(dest, src)
    keep_only(ydir, set(rules))


def other_form(db_dir, name):
    """daily.cvd ↔ daily.cld : une seule des deux doit rester (ClamAV refuse de démarrer avec deux versions d'une base)."""
    stem, ext = name.rsplit(".", 1)
    return Path(db_dir) / f"{stem}.{'cld' if ext == 'cvd' else 'cvd'}"


def install(path, clam_db_dir, progress=lambda m: None):
    """Installe un pack (de nouveau vérifié ici). Renvoie la liste des fichiers installés."""
    info = inspect(path, progress)
    sig, clam_db_dir = data_dir("signatures"), Path(clam_db_dir)
    clam_db_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path) as z:
        for name in info["files"]:
            progress(f"Installation de {name}…")
            with z.open(name) as src:
                _put(clam_db_dir / name if name in CLAM_FILES else sig / name, src)
            if name in CLAM_FILES:
                other_form(clam_db_dir, name).unlink(missing_ok=True)
        if "yara-forge-core.zip" in info["files"]:
            unpack_rules(sig / "yara-forge-core.zip", sig / "yara")
        (sig / "manifest.sig").unlink(missing_ok=True)
        for extra in ("manifest.sig", "manifest.json"):         # le manifeste en dernier : tout le reste est en place
            if extra in z.namelist():
                with z.open(extra) as src:
                    _put(sig / extra, src)
    return info["files"]


def export(dest_dir, clam_db_dir, progress=lambda m: None):
    """Recrée un pack à partir des signatures de ce PC (pour mettre à jour un autre PC hors ligne).

    ClamAV met à jour ses bases tout seul : elles ne correspondent alors plus au manifeste d'origine. Le pack reçoit donc un
    manifeste neuf, sauf si cette version exige des packs signés : seul le manifeste d'origine, inchangé, reste valable."""
    from .sigupdate import cvd_version
    sig, db, old = data_dir("signatures"), Path(clam_db_dir), installed_manifest()
    sources = {n: sig / n for n in OWN_FILES if (sig / n).exists()}
    for stem in ("main", "daily", "bytecode"):
        both = [db / f"{stem}.{ext}" for ext in ("cvd", "cld")]
        best = max((p for p in both if p.exists()), key=cvd_version, default=None)
        if best:
            sources[best.name] = best
    if not sources:
        raise PackError("aucune signature à exporter sur ce PC")
    files, newest = {}, 0
    for name, src in sources.items():
        progress(f"Lecture de {name}…")
        with open(src, "rb") as f:
            files[name] = {"sha256": sha256(f), "size": src.stat().st_size, **({"version": cvd_version(src)} if src.parent == db else {})}
        newest = max(newest, src.stat().st_mtime if src.parent == db else 0)
    same = {n: i.get("sha256") for n, i in (old.get("files") or {}).items()} == {n: i["sha256"] for n, i in files.items()}
    if public_key() and not (same and (sig / "manifest.sig").exists()):
        raise PackError("les signatures de ce PC ont été mises à jour depuis le dernier pack : un pack créé ici ne serait pas signé, et les "
                        "autres PC le refuseraient. Téléchargez plutôt le pack du jour sur la page GitHub de Malryx.")
    if same:
        raw = (sig / "manifest.json").read_bytes()
        date = _date(old)
    else:
        date = max(filter(None, (_date(old), datetime.fromtimestamp(newest, timezone.utc).replace(tzinfo=None) if newest else None)),
                   default=datetime.now(timezone.utc).replace(tzinfo=None))
        raw = json.dumps({"generated": date.isoformat(timespec="minutes") + "+00:00", "sources": old.get("sources") or [],
                          "files": files}, indent=2).encode("utf-8")
    out = Path(dest_dir) / f"malryx-signatures-{date or datetime.now():%Y%m%d}.zip"
    tmp = Path(f"{out}.part")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as z:
            for name, src in sources.items():
                progress(f"Copie de {name}…")
                z.write(src, name)
            z.writestr("manifest.json", raw)
            if same and (sig / "manifest.sig").exists():
                z.write(sig / "manifest.sig", "manifest.sig")
        os.replace(tmp, out)
    finally:
        tmp.unlink(missing_ok=True)         # clé pleine ou retirée : pas de pack à moitié écrit
    return out


def find_on(root):
    """Packs présents à la racine (ou dans un dossier « Malryx ») d'une clé USB."""
    root = Path(root)
    found = list(root.glob(PACK_GLOB)) + list((root / "Malryx").glob(PACK_GLOB))
    return sorted(found, key=lambda p: p.name, reverse=True)
