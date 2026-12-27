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
import threading
import time
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import elevate
from .paths import IS_WIN, data_dir, is_own_executable
from .settings import norm

QDIR = data_dir("quarantaine")
MAGIC = b"MLRXQ2\x00\x00"
CHUNK = 4 * 1024 * 1024
LEGACY_XOR_KEY = 0x5A

PROTECTED = tuple({w.lower().rstrip("\\") + d for w in ("c:\\windows", os.environ.get("SystemRoot") or "c:\\windows")
                   for d in ("\\system32\\", "\\syswow64\\", "\\winsxs\\", "\\explorer.exe", "\\servicing\\")}) + \
            ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/")


def is_protected(path):
    """Fichiers système vitaux : jamais déplacés (un faux positif rendrait Windows inutilisable)."""
    p = os.path.normcase(os.path.abspath(str(path)))
    return p.lower().startswith(PROTECTED)


def check(path):
    """Refuse les fichiers vitaux. À appeler AVANT d'arrêter le programme : l'arrêter puis refuser de le déplacer ne
    servirait qu'à faire planter Windows ou à couper la protection."""
    if is_protected(path):
        raise PermissionError("fichier système protégé : il n'est pas déplacé (analyse manuelle recommandée)")
    if is_own_executable(path):
        raise PermissionError("composant de Malryx : il n'est pas déplacé")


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
_KEY_LOCK = threading.Lock()


def _key(create=False):
    """create : seulement pour une nouvelle mise en quarantaine. Une clé devenue illisible (mot de passe Windows réinitialisé,
    fichier abîmé) est alors mise de côté et remplacée : sinon plus rien ne pourrait être isolé."""
    global _KEY
    with _KEY_LOCK:                 # deux fils créant chacun leur clé rendraient un élément illisible
        if _KEY:
            return _KEY
        kf = data_dir("quarantaine.key")
        if kf.exists():
            try:
                raw = kf.read_bytes()
                key = _dpapi(raw, False) if IS_WIN else raw
                if len(key) != 32:
                    raise OSError("clé de quarantaine abîmée")
                _KEY = key
                return _KEY
            except OSError:
                if not create:
                    raise OSError("clé de quarantaine illisible : la session Windows a changé depuis la mise en quarantaine")
                os.replace(kf, f"{kf}.illisible-{datetime.now():%Y%m%d-%H%M%S}")
        elif not create:
            raise OSError("clé de quarantaine introuvable")
        key, tmp = secrets.token_bytes(32), Path(f"{kf}.tmp")
        tmp.write_bytes(_dpapi(key, True) if IS_WIN else key)
        if not IS_WIN:
            os.chmod(tmp, 0o600)
        os.replace(tmp, kf)
        _KEY = key
        return _KEY


# ---------------------------------------------------------------------------- chiffrement
def _aad(sha, idx, last):
    return sha.encode() + struct.pack(">I?", idx, last)


def _encrypt_file(src, dst, sha):
    """Lit jusqu'à la vraie fin du fichier, même s'il change de taille entre-temps, et ne remplace `dst` qu'une fois complet."""
    aes = AESGCM(_key(create=True))
    base = secrets.token_bytes(8)
    tmp = Path(f"{dst}.tmp")
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            fo.write(MAGIC + base)
            idx, chunk = 0, fi.read(CHUNK)
            while True:
                following = fi.read(CHUNK)
                ct = aes.encrypt(base + struct.pack(">I", idx), chunk, _aad(sha, idx, not following))
                fo.write(struct.pack(">I", len(ct)) + ct)
                if not following:
                    break
                idx, chunk = idx + 1, following
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)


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
    check(path)
    sha = result.get("sha256")
    if not sha:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for c in iter(lambda: f.read(1 << 20), b""):
                h.update(c)
        sha = h.hexdigest()
    dest, meta_p = QDIR / f"{sha}.qtn", QDIR / f"{sha}.json"
    # le même fichier peut déjà être en quarantaine (deux copies identiques) : un échec ne doit pas effacer cet élément,
    # et chaque emplacement est retenu pour pouvoir remettre les deux copies à leur place
    before = meta_p.read_text(encoding="utf-8") if meta_p.exists() and dest.exists() else None
    others = [p for p in _places(_meta(sha)) if norm(p) != norm(path)][:50] if before else []
    size = path.stat().st_size
    _encrypt_file(path, dest, sha)
    _write_meta(sha, {"original": str(path), "others": others, "sha256": sha, "reasons": result.get("reasons"),
                      "threat": result.get("threat"), "size": size, "format": "AES-256-GCM",
                      "date": datetime.now().isoformat(timespec="seconds")})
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


def _write_meta(sha, meta):
    p = QDIR / f"{sha}.json"
    tmp = Path(f"{p}.tmp")
    tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, p)


def _meta(sha):
    """Fiche de l'élément ; vide si elle est abîmée."""
    try:
        m = json.loads((QDIR / f"{sha}.json").read_text(encoding="utf-8"))
        return m if isinstance(m, dict) else {}
    except ValueError:
        return {}


def _places(meta):
    """Emplacements d'origine encore à restaurer."""
    others = meta.get("others")
    return [p for p in (meta.get("original"), *(others if isinstance(others, list) else [])) if p and isinstance(p, str)]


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
        except (ValueError, OSError):
            continue
        if isinstance(m, dict) and m.get("sha256") and m.get("original"):
            m.setdefault("format", "XOR (ancien)")
            items.append(m)
    return sorted(items, key=lambda m: m.get("date") or "", reverse=True)


def count():
    return sum(1 for _ in QDIR.glob("*.json"))


def _free(orig):
    """Chemin libre : ne jamais écraser un fichier présent, même restauré auparavant."""
    orig = Path(orig)
    free, n = orig, 1
    while os.path.lexists(free):
        free = orig.with_name(orig.stem + "_restauré" + (f"_{n}" if n > 1 else "") + orig.suffix)
        n += 1
    return free


def _todo(sha, folder=None):
    """[(emplacement d'origine, destination)]. Dans un dossier choisi par l'utilisateur, une seule copie suffit."""
    places = _places(_meta(sha))
    if not places:
        raise ValueError("fiche de quarantaine abîmée : emplacement d'origine inconnu")
    if folder:
        name = places[0].replace("\\", "/").rsplit("/", 1)[-1]
        return [(places[0], _free(Path(folder) / name))]
    return [(p, _free(p)) for p in places]


def _placed(sha, place, last=False):
    """L'emplacement `place` est servi : l'élément quitte la quarantaine quand il n'en reste plus (ou si last)."""
    meta = _meta(sha)
    left = [] if last else [p for p in _places(meta) if p != place]
    if left:
        meta["original"], meta["others"] = left[0], left[1:]
        _write_meta(sha, meta)
    else:
        delete(sha)


def restore(sha, settings=None, folder=None):
    """Remet le fichier à sa place, ou à toutes ses places si des copies identiques avaient été isolées. Renvoie la première.
    settings : le fichier est ajouté à la liste autorisée AVANT d'être écrit, sinon la protection en temps réel le
    remettrait aussitôt en quarantaine. folder : dossier de remplacement (clé USB absente, dossier supprimé…)."""
    first = None
    for place, dst in _todo(sha, folder):
        added = settings.allow([dst]) if settings else []
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            _decrypt_file(QDIR / f"{sha}.qtn", dst, sha)
        except BaseException:
            if added:
                settings.disallow(added)
            raise
        first = first or dst
        _placed(sha, place, last=bool(folder))
    return first


def restore_many(shas, progress=None, settings=None, folder=None):
    """Restaure un lot ; une seule demande d'autorisation si des dossiers sont protégés. Renvoie [(sha, chemin ou None, raison)]."""
    res, waiting = {}, []
    for i, sha in enumerate(shas):
        if progress:
            progress(f"Restauration {i + 1}/{len(shas)}…")
        try:
            res[sha] = (restore(sha, settings, folder), None)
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
        jobs, tmps, reason, added = [], [], "accès refusé, même en administrateur", []
        try:
            for sha in waiting:
                tmp = data_dir("elevation") / f"{secrets.token_hex(8)}.bin"
                tmps.append(tmp)
                _decrypt_file(QDIR / f"{sha}.qtn", tmp, sha)
                h = hashlib.sha256()
                with open(tmp, "rb") as f:
                    for c in iter(lambda: f.read(1 << 20), b""):
                        h.update(c)
                for place, dst in _todo(sha, folder):
                    jobs.append({"sha": sha, "place": place, "src": str(tmp), "dst": str(dst), "sha256": h.hexdigest()})
            added = settings.allow([j["dst"] for j in jobs]) if settings else []
            elevate.run("place", files=[{k: j[k] for k in ("src", "dst", "sha256")} for j in jobs])
        except elevate.Cancelled:
            reason = "autorisation administrateur refusée"
        except (OSError, ValueError) as e:
            reason = explain(e)
        finally:
            for t in tmps:
                t.unlink(missing_ok=True)
        ok = [j for j in jobs if os.path.exists(j["dst"])]
        if added:
            gone = {j["dst"] for j in jobs} - {j["dst"] for j in ok}
            settings.disallow([a for a in added if a in gone])
        for j in ok:
            _placed(j["sha"], j["place"], last=bool(folder))
        for sha in waiting:
            mine = [j for j in jobs if j["sha"] == sha]
            good = [j for j in ok if j["sha"] == sha]
            res[sha] = (Path(good[0]["dst"]), None) if mine and len(good) == len(mine) else (None, reason)
    return [(s, *res[s]) for s in shas]


def delete(sha):
    for ext in (".qtn", ".json"):
        p = QDIR / f"{sha}{ext}"
        if p.exists():
            p.unlink()
