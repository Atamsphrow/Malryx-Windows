"""Quarantaine chiffrée AES-256-GCM.

- Clé aléatoire de 256 bits propre à chaque installation, protégée par Windows DPAPI
  (CryptProtectData, portée utilisateur) : sans la session Windows de l'utilisateur, la clé est inutilisable.
- Chiffrement par blocs de 4 Mo (la mémoire reste faible même pour un fichier de 200 Mo).
  Chaque bloc est authentifié avec son index et un drapeau « dernier bloc » : un fichier tronqué,
  réordonné ou modifié est rejeté à la restauration.
- Les anciens éléments (format XOR des versions ≤ 2.2) restent lisibles pour être restaurés ou supprimés.
"""
import hashlib
import json
import os
import secrets
import stat
import struct
import time
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import elevate
from .paths import IS_WIN, data_dir, is_own_executable

QDIR = data_dir("quarantaine")
MAGIC = b"MLRXQ2\x00\x00"
CHUNK = 4 * 1024 * 1024
LEGACY_XOR_KEY = 0x5A

PROTECTED = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\",
             "c:\\windows\\explorer.exe", "c:\\windows\\servicing\\", "/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/")


def is_protected(path):
    """Fichiers système vitaux : jamais déplacés (un faux positif rendrait Windows inutilisable)."""
    p = os.path.normcase(os.path.abspath(str(path)))
    return p.lower().startswith(PROTECTED)


def explain(e):
    """Erreur Windows → texte court et lisible (sans le code ni le chemin entre guillemets et \\\\ doublés)."""
    code = getattr(e, "winerror", None)
    if code == 5:
        return "accès refusé"
    if code in (32, 33):
        return "fichier utilisé par un autre programme"
    return getattr(e, "strerror", None) or str(e)


def _remove(path, tries=4):
    """Supprime l'original ; Windows peut garder un .exe verrouillé un court instant après l'arrêt du programme."""
    for i in range(tries):
        try:
            os.remove(path)
            return
        except PermissionError:
            if i == tries - 1:
                raise
            if IS_WIN:
                try:
                    os.chmod(path, stat.S_IWRITE)      # attribut « lecture seule »
                except OSError:
                    pass
            time.sleep(0.15)


# ---------------------------------------------------------------------------- clé protégée
def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data, len(data))
    inp, out = BLOB(len(data), buf), BLOB()
    entropy_raw = b"Malryx-Quarantine-v2"
    ebuf = ctypes.create_string_buffer(entropy_raw, len(entropy_raw))
    ent = BLOB(len(entropy_raw), ebuf)
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    args = (ctypes.byref(inp), "Malryx" if protect else None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out))
    if not fn(*args):  # 0x1 = CRYPTPROTECT_UI_FORBIDDEN
        raise OSError("DPAPI a refusé l'opération")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


_KEY = None


def _key():
    global _KEY
    if _KEY:
        return _KEY
    kf = data_dir("quarantaine.key")
    if kf.exists():
        raw = kf.read_bytes()
        _KEY = _dpapi(raw, False) if IS_WIN else raw
    else:
        _KEY = secrets.token_bytes(32)
        if IS_WIN:
            kf.write_bytes(_dpapi(_KEY, True))
        else:
            kf.write_bytes(_KEY)
            os.chmod(kf, 0o600)
    return _KEY


# ---------------------------------------------------------------------------- chiffrement
def _aad(sha, idx, last):
    return sha.encode() + struct.pack(">I?", idx, last)


def _encrypt_file(src, dst, sha):
    aes = AESGCM(_key())
    base = secrets.token_bytes(8)
    size = os.path.getsize(src)
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fo.write(MAGIC + base)
        idx, done = 0, 0
        while True:
            chunk = fi.read(CHUNK)
            done += len(chunk)
            last = done >= size
            ct = aes.encrypt(base + struct.pack(">I", idx), chunk, _aad(sha, idx, last))
            fo.write(struct.pack(">I", len(ct)) + ct)
            idx += 1
            if last:
                break


def _decrypt_file(src, dst, sha):
    with open(src, "rb") as fi:
        head = fi.read(len(MAGIC))
        if head != MAGIC:  # ancien format XOR
            fi.seek(0)
            data = fi.read()
            Path(dst).write_bytes(bytes(b ^ LEGACY_XOR_KEY for b in data))
            return
        aes = AESGCM(_key())
        base = fi.read(8)
        tmp = Path(str(dst) + ".malryx-tmp")
        with open(tmp, "wb") as fo:
            idx = 0
            while True:
                n = fi.read(4)
                if len(n) < 4:
                    tmp.unlink(missing_ok=True)
                    raise ValueError("élément de quarantaine tronqué ou corrompu")
                ct = fi.read(struct.unpack(">I", n)[0])
                pos = fi.tell()
                last = fi.read(1) == b""
                fi.seek(pos)
                try:
                    fo.write(aes.decrypt(base + struct.pack(">I", idx), ct, _aad(sha, idx, last)))
                except Exception:
                    fo.close(); tmp.unlink(missing_ok=True)
                    raise ValueError("authentification AES-GCM échouée : élément modifié ou corrompu")
                idx += 1
                if last:
                    break
        os.replace(tmp, dst)


# ---------------------------------------------------------------------------- API
def quarantine(path, result, defer=None):
    """Chiffre puis supprime l'original. Si Windows refuse la suppression faute de droits et que `defer` est une liste,
    la copie chiffrée est gardée et l'élément y est ajouté : l'appelant termine en administrateur (voir treat.py)."""
    QDIR.mkdir(exist_ok=True)
    path = Path(path)
    if is_protected(path):
        raise PermissionError("fichier système protégé : il n'est pas déplacé (analyse manuelle recommandée)")
    if is_own_executable(path):
        raise PermissionError("composant de Malryx : il n'est pas déplacé")
    sha = result.get("sha256")
    if not sha:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for c in iter(lambda: f.read(1 << 20), b""):
                h.update(c)
        sha = h.hexdigest()
    dest, meta_p = QDIR / f"{sha}.qtn", QDIR / f"{sha}.json"
    # le même fichier peut déjà être en quarantaine (deux copies identiques) : un échec ne doit pas effacer cet élément
    before = meta_p.read_text(encoding="utf-8") if meta_p.exists() and dest.exists() else None
    size = path.stat().st_size
    _encrypt_file(path, dest, sha)
    meta = {"original": str(path), "sha256": sha, "reasons": result.get("reasons"), "threat": result.get("threat"),
            "size": size, "format": "AES-256-GCM", "date": datetime.now().isoformat(timespec="seconds")}
    meta_p.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        _remove(path)
    except OSError:
        waiting = {"path": str(path), "sha256": sha, "before": before}
        if defer is not None and elevate.needs_admin(path):
            defer.append(waiting)
            return dest
        discard(waiting)
        raise
    return dest


def discard(waiting):
    """Annule une mise en quarantaine dont l'original n'a pas pu être supprimé."""
    dest, meta_p = QDIR / f"{waiting['sha256']}.qtn", QDIR / f"{waiting['sha256']}.json"
    if waiting["before"] is not None:
        meta_p.write_text(waiting["before"], encoding="utf-8")
    else:
        dest.unlink(missing_ok=True)
        meta_p.unlink(missing_ok=True)


def list_items():
    items = []
    for p in sorted(QDIR.glob("*.json")):
        try:
            m = json.loads(p.read_text(encoding="utf-8"))
            m.setdefault("format", "XOR (ancien)")
            items.append(m)
        except ValueError:
            continue
    return sorted(items, key=lambda m: m.get("date", ""), reverse=True)


def _target(sha):
    orig = Path(json.loads((QDIR / f"{sha}.json").read_text(encoding="utf-8"))["original"])
    free, n = orig, 1
    while free.exists():        # ne jamais écraser un fichier présent, même restauré auparavant
        free = orig.with_name(orig.stem + "_restauré" + (f"_{n}" if n > 1 else "") + orig.suffix)
        n += 1
    return free


def restore(sha):
    orig = _target(sha)
    orig.parent.mkdir(parents=True, exist_ok=True)
    _decrypt_file(QDIR / f"{sha}.qtn", orig, sha)
    delete(sha)
    return orig


def restore_many(shas, progress=None):
    """Restaure un lot ; une seule demande d'autorisation si des dossiers sont protégés. Renvoie [(sha, chemin ou None, raison)]."""
    res, waiting = {}, []
    for i, sha in enumerate(shas):
        if progress:
            progress(f"Restauration {i + 1}/{len(shas)}…")
        try:
            res[sha] = (restore(sha), None)
        except PermissionError as e:
            if elevate.available():
                waiting.append(sha)
            else:
                res[sha] = (None, explain(e))
        except (OSError, ValueError) as e:
            res[sha] = (None, explain(e))
    if waiting:
        if progress:
            progress("Autorisation administrateur demandée par Windows…")
        jobs, reason = [], "accès refusé, même en administrateur"
        try:
            for sha in waiting:
                tmp = data_dir("elevation") / f"{secrets.token_hex(8)}.bin"
                _decrypt_file(QDIR / f"{sha}.qtn", tmp, sha)
                h = hashlib.sha256()
                with open(tmp, "rb") as f:
                    for c in iter(lambda: f.read(1 << 20), b""):
                        h.update(c)
                jobs.append({"sha": sha, "src": str(tmp), "dst": str(_target(sha)), "sha256": h.hexdigest()})
            elevate.run("place", files=[{k: j[k] for k in ("src", "dst", "sha256")} for j in jobs])
        except elevate.Cancelled:
            reason = "autorisation administrateur refusée"
        except (OSError, ValueError) as e:
            reason = explain(e)
        finally:
            for j in jobs:
                Path(j["src"]).unlink(missing_ok=True)
        placed = {j["sha"]: Path(j["dst"]) for j in jobs if os.path.exists(j["dst"])}
        for sha in waiting:
            if sha in placed:
                delete(sha)
            res[sha] = (placed.get(sha), None if sha in placed else reason)
    return [(s, *res[s]) for s in shas]


def delete(sha):
    for ext in (".qtn", ".json"):
        p = QDIR / f"{sha}{ext}"
        if p.exists():
            p.unlink()
