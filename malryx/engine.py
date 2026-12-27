"""Moteur de détection multi-couches : signatures SHA-256, YARA, ClamAV, VirusTotal, heuristiques."""
import contextlib
import functools
import hashlib
import io
import json
import math
import os
import re
import stat
import threading
import time
import urllib.error
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import known, winsys
from .hashdb import HashDB
from .paths import VERSION, data_dir, resource

try:
    import yara
except ImportError:
    yara = None

MAX_SIZE = 200 * 1024 * 1024
BIG = 32 * 1024 * 1024          # au-delà, un seul fichier à la fois en mémoire
MAX_INNER = 400 * 1024 * 1024   # contenu décompressé contrôlé dans un APK / JAR
EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".sys", ".cpl", ".msi", ".elf"}
# modules et bibliothèques : l'en-tête d'un exécutable Windows y est normal, ce n'est pas un déguisement
MODULE_EXT = {".ocx", ".drv", ".ax", ".mui", ".mun", ".efi", ".node", ".pyd", ".tlb", ".acm", ".tsp", ".xll", ".vst3",
              ".rll", ".winmd", ".ime"}
SCRIPT_EXT = {".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".lnk"}
PROGRAM_EXT = EXEC_EXT | MODULE_EXT | SCRIPT_EXT
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp3", ".mp4", ".zip"}
RISKY_DIRS = ("\\temp\\", "/tmp/", "\\appdata\\", "\\startup\\", "\\démarrage\\", "\\downloads\\",
              "/downloads/", "\\public\\")

INTERESTING_EXT = EXEC_EXT | SCRIPT_EXT | {
    ".apk", ".xapk", ".jar", ".dex", ".so", ".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".docm", ".xlsm",
    ".pptm", ".doc", ".xls", ".rtf", ".pdf", ".one", ".chm", ".reg", ".py", ".sh", ".inf", ".url", ".appx", ".msix"}
NOISY_PARTS = ("\\cache\\", "\\code cache\\", "\\gpucache\\", "\\indexeddb\\", "\\service worker\\",
               "\\cache2\\", "\\webcache", "\\packages\\microsoft.", "\\crashpad\\", "\\logs\\",
               "\\microsoft\\windows\\explorer\\", "\\windows defender\\", "/.cache/")
PERSONAL_DIRS = ("\\downloads\\", "\\desktop\\", "\\documents\\", "\\pictures\\", "\\téléchargements\\",
                 "\\bureau\\", "/downloads/", "/desktop/", "/documents/")


@functools.cache
def _personal_roots():
    return tuple({p.rstrip(os.sep).lower() + os.sep for d in winsys.user_dirs() for p in (os.path.normcase(str(d)), winsys.real(d))})


def is_personal(path):
    """Dans le Bureau, Documents, Téléchargements ou Images, où qu'ils se trouvent (OneDrive, autre disque…) : tous les
    fichiers y sont analysés, et pas seulement les programmes. Pour un dossier, `path` se termine par un séparateur."""
    p = str(path).lower()
    return any(d in p for d in PERSONAL_DIRS) or p.startswith(_personal_roots())


def is_noisy(path):
    p = str(path).lower()
    return any(n in p for n in NOISY_PARTS)


def is_interesting(path, check_header=True):
    """Fichier susceptible de contenir du code exécutable (filtre des analyses rapides et du temps réel).
    path : chemin, ou élément de os.scandir (sa taille est alors déjà connue : un fichier vide n'est pas ouvert)."""
    ext = os.path.splitext(os.fspath(path))[1].lower()
    if ext in INTERESTING_EXT:
        return True
    if ext not in ("", ".tmp", ".dat", ".bin", ".bak"):
        return False
    if not check_header:
        return True
    try:
        if isinstance(path, os.DirEntry):
            st = path.stat()
            if st.st_size < 4 or not stat.S_ISREG(st.st_mode) or winsys.cloud_only(st):
                return False
        with open(path, "rb") as f:
            h = f.read(4)
        return h[:2] == b"MZ" or h == b"\x7fELF"
    except OSError:
        return False


MALWARE, SUSPECT, OK, ERROR = "MALVEILLANT", "SUSPECT", "OK", "ERREUR"


def registry_result(f):
    """Détournement du registre, présenté comme un résultat d'analyse."""
    bad = f.get("severity") == "élevé" or f["value"] in ("Shell", "Userinit")
    return {"path": winsys.registry_path(f), "verdict": MALWARE if bad else SUSPECT, "threat": "Détournement du registre", "sha256": None,
            "score": 60, "reasons": [f["reason"]], "registry": f, "time": datetime.now().isoformat()}


def signatures_dir():
    """Signatures téléchargées (mises à jour) ; à défaut, celles embarquées dans l'exe."""
    return data_dir("signatures")


def _sig_file(*parts):
    p = signatures_dir().joinpath(*parts)
    return p if p.exists() else resource("signatures", *parts)


# Scripts : (textes dont un au moins doit être présent, motif, explication, points). Chercher un texte est bien plus rapide qu'un
# motif. Les distances sont limitées : « certutil » répété 50 000 fois dans un fichier piégé bloquait Malryx vingt secondes.
SCRIPT_RULES = [(hints, re.compile(pat), label, pts) for hints, pat, label, pts in (
    (("-e",), r"-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{60}", "commande PowerShell encodée", 30),
    (("downloadstring", "downloadfile", "invoke-webrequest", "iwr", "bitsadmin", "-urlcache"),
     r"downloadstring|downloadfile|invoke-webrequest|\biwr\s|bitsadmin\s+/transfer|certutil.{1,500}?-urlcache", "téléchargement de code", 20),
    (("invoke-expression", "iex"), r"invoke-expression|\biex\b", "exécution dynamique (IEX)", 15),
    (("hid",), r"-w(indowstyle)?\s+hid", "fenêtre cachée", 15),
    (("vssadmin", "wbadmin", "recoveryenabled"), r"vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit.{1,500}?recoveryenabled\s+no",
     "suppression des sauvegardes (ransomware)", 40),
    (("set-mppreference", "add-mppreference"), r"set-mppreference.{1,500}?-disable|add-mppreference.{1,500}?-exclusion",
     "désactivation de Windows Defender", 40),
    (("wscript.shell", "shell.application"), r"wscript\.shell|shell\.application", "accès au shell Windows", 10),
    (("schtasks", "\\run"), r"schtasks\s+/create|reg\s+add\s++.{0,500}?\\run\b", "création de persistance", 20),
)]


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def _sample(data, total=65536, block=64):
    """Petits blocs pris partout dans le fichier : l'entropie reste juste (à 0,01 près pour un fichier dense), en moitié moins de temps."""
    step = len(data) // total * block
    return b"".join([data[i:i + block] for i in range(0, len(data), step)]) if step > block else data


def _as_text(head):
    """Texte d'un script, y compris en UTF-16 (Bloc-notes, PowerShell ISE) : sans cela aucune règle ne le reconnaissait."""
    return head.decode("utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "ignore")


def user_hashes_file():
    return data_dir("signatures_utilisateur.txt")


def user_rules_dir():
    return data_dir("regles_yara")


class Engine:
    def __init__(self, settings, clamav=None, log=print):
        self.settings, self.clamav, self.log = settings, clamav, log
        self._vt_lock = threading.Lock()
        self._vt_last = 0.0
        self._vt_cache = {}
        self._cache = {}
        self._cache_lock = threading.Lock()
        self._big = threading.Lock()
        self._load_lock, self._compile_lock = threading.Lock(), threading.Lock()
        self._loaded = None
        self.rules_ready = threading.Event()        # toutes les règles YARA sont en service (et pas seulement les intégrées)
        self.programs = None                        # programmes déjà vérifiés (voir known.py)
        self.bad_hashes, self.hashdb = {}, HashDB()
        self.rules, self.rule_count = None, 0
        self.bad_rules = []                         # fichiers de règles écartés car invalides
        self.reload()

    # ---------- chargement ----------
    def _signature_files(self):
        out = []
        for f in (resource("hashes.txt"), user_hashes_file(), _sig_file("malryx-hashes.bin"), *self._yara_sources().values()):
            try:
                st = os.stat(f)
                out.append((str(f), st.st_size, st.st_mtime_ns))
            except OSError:
                continue
        return out

    def reload(self):
        """Relit les signatures si elles ont changé, et oublie alors les verdicts déjà rendus.
        Les anciennes restent en service jusqu'à ce que les nouvelles soient prêtes : jamais de moment sans protection."""
        with self._load_lock:
            files = self._signature_files()
            if files == self._loaded:
                return
            bad = {}
            for f in (resource("hashes.txt"), user_hashes_file()):
                bad.update(self._read_hashes(f))
            db, p = HashDB(), Path(_sig_file("malryx-hashes.bin"))
            try:
                if p.exists():
                    db.open(p)
            except (ValueError, OSError) as e:
                self.log(f"[Signatures] base de hashes ignorée : {e}")
            self.bad_hashes, self.hashdb = bad, db
            self._loaded = files
            self._load_yara()
            self.forget()

    def forget(self):
        """Oublie les verdicts en mémoire (signatures, sensibilité ou moteurs modifiés). Les programmes vérifiés avec
        exactement les mêmes moteurs restent connus."""
        self._cache = {}
        try:
            self.save_known()
            self.programs = known.KnownFiles(self.fingerprint(), known.PROGRAMS) if self.settings["remember_clean"] else None
        except (OSError, ValueError):
            self.programs = None

    def save_known(self):
        p = self.programs
        if p and p.changed and p.fp.hex() == self.fingerprint():        # sinon : signatures changées depuis, rien n'est retenu
            p.save(complete=False)

    def clam_expected(self):
        """ClamAV doit-il donner son avis ? (« indisponible » : absent de ce PC)"""
        return bool(self.clamav and self.settings["clamav"] and self.clamav.state != "indisponible")

    def fingerprint(self):
        """Change dès que le verdict d'un fichier pourrait changer : version, signatures, règles, bases ClamAV, réglages.
        ClamAV compte même s'il charge encore : ce qui a été vérifié hier avec les mêmes bases reste vérifié."""
        s = self.settings
        what = [VERSION, self._signature_files(), self.clamav.db_key() if self.clam_expected() else None, s["sensitivity"],
                bool(s["use_vt"] and s["vt_key"])]
        return hashlib.sha256(json.dumps(what).encode()).hexdigest()

    def surely_clean(self, res):
        """Vrai si TOUS les moteurs actifs ont vraiment analysé ce fichier et l'ont déclaré sain : il peut être retenu."""
        return res["verdict"] == OK and not res.get("partial") and bool(res.get("clam") or not self.clam_expected()) \
            and self.rules_ready.is_set()

    @staticmethod
    def _read_hashes(f):
        """SHA-256 → nom, depuis un fichier texte ou CSV."""
        out = {}
        if not Path(f).exists():
            return out
        for line in Path(f).read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip().strip('"')
            if not line or line.startswith("#"):
                continue
            parts = re.split(r'[\s,;"]+', line)
            for i, p in enumerate(parts):  # accepte aussi les CSV de MalwareBazaar
                if re.fullmatch(r"[0-9a-fA-F]{64}", p):
                    name = next((x for x in parts[i + 1:] if x and not re.fullmatch(r"[0-9a-fA-F]{32,128}", x)), "hash connu")
                    out[p.lower()] = name
                    break
        return out

    def _yara_sources(self):
        files = {}
        dirs = [("malryx", resource("rules")), ("forge", Path(_sig_file("yara"))), ("perso", user_rules_dir())]
        for ns, d in dirs:
            if Path(d).exists():
                for p in sorted(Path(d).rglob("*.yar*")):
                    files[f"{ns}_{p.relative_to(d).as_posix()}"] = str(p)       # deux dossiers peuvent contenir le même nom
        return files

    @staticmethod
    def _include(name, _file, _ns):
        """Règle personnelle qui en inclut une autre (include "x.yar")."""
        for d in (user_rules_dir(), resource("rules")):
            if (Path(d) / name).is_file():
                return (Path(d) / name).read_text(encoding="utf-8", errors="replace")
        return None

    def _compile(self, files):
        """Les règles sont lues par Python et non par libyara, qui n'ouvre pas les chemins accentués sous Windows
        (C:\\Users\\Hélène\\…) : toutes les règles étaient alors écartées."""
        return yara.compile(sources={k: Path(v).read_text(encoding="utf-8", errors="replace") for k, v in files.items()},
                            include_callback=self._include)

    def _use_rules(self, rules, full):
        self.rules, self.rule_count = rules, sum(1 for _ in rules) if rules else 0
        self.rules_ready.set() if full else self.rules_ready.clear()

    def _load_yara(self):
        """Règles intégrées + YARA Forge + règles personnelles. La compilation (plusieurs milliers de règles)
        est mise en cache sur disque et refaite en arrière-plan seulement quand les sources changent."""
        files = self._yara_sources() if yara else {}
        if not files:
            self._use_rules(None, True)
            return
        key = hashlib.sha256(json.dumps({k: [v, os.path.getsize(v), os.path.getmtime(v)] for k, v in files.items()},
                                        sort_keys=True).encode()).hexdigest()
        cache, cache_key = data_dir("yara.compiled"), data_dir("yara.compiled.key")
        try:
            if cache.exists() and cache_key.read_text() == key:
                with open(cache, "rb") as f:
                    self._use_rules(yara.load(file=f), True)
                return
        except (yara.Error, OSError):
            pass
        own = {k: v for k, v in files.items() if k.startswith("malryx_")}
        if self.rules is None and own:  # premier chargement : au moins les règles intégrées, tout de suite
            try:
                self._use_rules(self._compile(own), len(own) == len(files))
                if len(own) == len(files):
                    return
            except (yara.Error, OSError):
                pass
        self.rules_ready.clear()
        wanted = self._loaded

        def full():
            try:
                rules, self.bad_rules = self._compile(files), []
            except yara.Error:
                # une règle invalide ne doit pas tout bloquer : on écarte les fichiers fautifs un par un
                good, self.bad_rules = {}, []
                for k, v in files.items():
                    try:
                        self._compile({k: v}); good[k] = v
                    except yara.Error as e:
                        self.bad_rules.append(f"{Path(v).name} : {e}")
                        self.log(f"[YARA] règle ignorée ({Path(v).name}) : {e}")
                rules = self._compile(good) if good else self.rules
            if rules:
                try:
                    tmp = Path(str(cache) + ".tmp")
                    with open(tmp, "wb") as f:
                        rules.save(file=f)
                    os.replace(tmp, cache); cache_key.write_text(key)
                except (yara.Error, OSError):
                    pass
            if self._loaded is wanted:      # sinon une mise à jour plus récente a déjà pris le relais
                self._use_rules(rules, True)
                self.forget()
                self.log(f"[YARA] {self.rule_count} règles chargées")

        def run():
            with self._compile_lock:
                try:
                    full()
                except Exception as e:      # mémoire insuffisante, fichier supprimé entre-temps… : les règles en service restent
                    self.log(f"[YARA] chargement incomplet : {type(e).__name__}: {e}")
                    self.rules_ready.set()
        threading.Thread(target=run, daemon=True, name="yara-compile").start()

    def add_hashes_from_file(self, path):
        """Importe les SHA-256 d'un fichier texte ou CSV. Renvoie le nombre de nouvelles signatures."""
        new = {h: n for h, n in self._read_hashes(path).items() if h not in self.bad_hashes}
        if new:
            with open(user_hashes_file(), "a", encoding="utf-8") as out:
                out.write("\n" + "".join(f"{h} {n}\n" for h, n in new.items()))
            self.bad_hashes = {**self.bad_hashes, **new}
            self.forget()
        return len(new)

    def status(self):
        return {
            "signatures": len(self.bad_hashes) + len(self.hashdb),
            "hashdb_date": self.hashdb.date,
            "yara": self.rule_count,
            "clamav": self.clamav.state if self.clamav else "absent",
            "virustotal": bool(self.settings["use_vt"] and self.settings["vt_key"] and not self.settings["offline"]),
        }

    def is_excluded(self, path):
        return self.settings.is_excluded(path)

    # ---------- VirusTotal ----------
    def forget_vt(self):
        self._vt_cache = {}

    def vt_lookup(self, sha):
        key = self.settings["vt_key"]
        if not key or self.settings["offline"]:
            return None
        if sha in self._vt_cache:
            return self._vt_cache[sha]
        with self._vt_lock:  # API gratuite : 4 requêtes / minute
            wait = 15 - (time.time() - self._vt_last)
            if wait > 0:
                time.sleep(wait)
            self._vt_last = time.time()
        from . import netfetch
        try:
            with netfetch.open_url(f"https://www.virustotal.com/api/v3/files/{sha}", headers={"x-apikey": key}, timeout=20) as r:
                attrs = json.load(r)["data"]["attributes"]
                n = attrs["last_analysis_stats"].get("malicious", 0)
                label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
                self._vt_cache[sha] = (n, label)
                return n, label
        except urllib.error.HTTPError as e:
            if e.code == 404:
                self._vt_cache[sha] = (0, None)
                return 0, None
        except Exception:
            pass
        return None

    # ---------- heuristiques ----------
    def _heuristics(self, path, head):
        reasons, score = [], 0
        p = str(path).lower()
        name = Path(p).name
        suffixes = [s for s in Path(name).suffixes if len(s) <= 6]
        ext = suffixes[-1] if suffixes else ""

        if len(suffixes) >= 2 and suffixes[-2] in DOC_EXT and ext in EXEC_EXT | SCRIPT_EXT:
            score += 45; reasons.append(f"double extension trompeuse ({''.join(suffixes[-2:])})")
        if re.search(r"\s{5,}\.(exe|scr|bat|cmd|com)$", name) or "\u202e" in name:
            score += 45; reasons.append("nom de fichier maquillé (espaces/RTLO)")
        is_pe = head[:2] == b"MZ"
        is_elf = head[:4] == b"\x7fELF"
        if is_pe and ext == ".tmp":         # les installateurs s'extraient ainsi dans le dossier temporaire
            score += 20; reasons.append("exécutable Windows temporaire (en-tête MZ)")
        elif is_pe and ext not in EXEC_EXT | MODULE_EXT:
            score += 30; reasons.append("exécutable Windows déguisé (en-tête MZ)")
        if (is_pe or is_elf or ext in EXEC_EXT | SCRIPT_EXT) and any(d in p for d in RISKY_DIRS):
            score += 15; reasons.append("exécutable/script dans un dossier à risque")
        if ("\\startup\\" in p or "\\démarrage\\" in p) and ext in SCRIPT_EXT | EXEC_EXT:
            score += 20; reasons.append("lancement automatique au démarrage")
        if is_pe or is_elf or ext in {".dex", ".so"}:
            e = entropy(_sample(head[:1024 * 1024]))
            if e > 7.4:
                score += 20; reasons.append(f"entropie très élevée {e:.2f} (packé / chiffré)")
            if is_pe and len(head) > 0x40:
                low = head.lower()
                if b"upx0" in low and b"upx1" in low:
                    score += 10; reasons.append("compressé avec UPX")
        if ext in SCRIPT_EXT or ext in {".txt", ""} and head[:2] != b"MZ":
            text = _as_text(head[:512 * 1024]).lower()
            for hints, pat, label, pts in SCRIPT_RULES:
                if any(h in text for h in hints) and pat.search(text):
                    score += pts; reasons.append(label)
        return score, reasons

    def _yara(self, res, malicious, data, origin=""):
        rules = self.rules
        if not rules:
            return
        try:
            matches = rules.match(data=data, timeout=30)
        except yara.Error:
            res["partial"] = True           # délai dépassé : le fichier n'est pas déclaré sain pour autant
            return
        for m in matches:
            tag = f"YARA : {m.rule}{origin}"
            try:
                sc = int(m.meta["score"] or 0)      # règles YARA Forge : score de 0 à 100
            except (KeyError, ValueError, TypeError):
                sc = None
            if sc is not None:
                if sc >= 75:
                    malicious.append(tag)
                else:
                    res["score"] += 40 if sc >= 60 else 15; res["reasons"].append(f"{tag} (score {sc})")
            elif m.meta.get("severity", "high") == "high":
                malicious.append(tag)
            else:
                res["score"] += 40; res["reasons"].append(tag)

    def _inner_code(self, res, malicious, data):
        """APK / JAR : le code compressé (.dex, .so) est contrôlé lui aussi. Un élément abîmé, volontairement ou non,
        n'empêche pas de voir les suivants."""
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
        except Exception:
            return
        left = MAX_INNER
        for info in z.infolist():
            if not info.filename.endswith((".dex", ".so")) or info.file_size >= 60 * 1024 * 1024:
                continue
            left -= info.file_size
            if left < 0:
                break
            try:
                inner = z.read(info)
            except Exception:               # zlib.error, EOFError, chiffrement, format inconnu…
                continue
            self._yara(res, malicious, inner, origin=f" ({info.filename})")

    # ---------- scan ----------
    def scan_file(self, path, extra_score=0, extra_reasons=None, force_vt=False, fresh=False):
        """Analyse un fichier. Les verdicts sont mis en cache (chemin, taille, date) : un fichier déjà analysé
        (par exemple au téléchargement) est jugé instantanément lorsqu'il est exécuté. fresh=True : toujours relire."""
        # après une mise à jour, self._cache et self.programs sont d'autres objets : un verdict déjà périmé n'y entre pas
        key, cache, programs = None, self._cache, self.programs
        if not extra_score and not extra_reasons and not force_vt:
            try:
                stamp = winsys.stamp(path)
                key = (os.path.normcase(str(path)), *stamp)
            except (OSError, ValueError):
                pass
            cached = cache.get(key) if key and not fresh else None
            if cached is not None:
                return dict(cached, reasons=list(cached["reasons"]))
            if key and not fresh and programs and programs.has(path, stamp):
                return {"path": str(path), "sha256": None, "verdict": OK, "score": 0, "threat": None, "reasons": [], "known": True,
                        "size": stamp[0], "time": datetime.now().isoformat(timespec="seconds")}
        res = self._scan_file(path, extra_score, extra_reasons, force_vt)
        if key and res["verdict"] != ERROR and not res.get("partial"):
            program = os.path.splitext(key[0])[1] in PROGRAM_EXT
            if program or res["verdict"] != OK or not fresh:        # une analyse complète ne remplit pas la mémoire de photos
                with self._cache_lock:
                    if len(cache) >= 10_000:
                        cache.clear()
                    cache[key] = dict(res, reasons=list(res["reasons"]))
            if program and programs and not fresh and self.surely_clean(res):
                programs.add(path, stamp)
        return res

    def _scan_file(self, path, extra_score=0, extra_reasons=None, force_vt=False):
        path = Path(path)
        res = {"path": str(path), "sha256": None, "verdict": OK, "score": extra_score, "threat": None,
               "reasons": list(extra_reasons or []), "time": datetime.now().isoformat(timespec="seconds")}
        try:
            st = path.stat()
            size = res["size"] = st.st_size
            if winsys.cloud_only(st):
                res["reasons"].append("non analysé : fichier en ligne uniquement (il le sera dès son téléchargement sur ce PC)")
                res["partial"] = True
                return res
            if size > MAX_SIZE:
                res["reasons"].append("ignoré (> 200 Mo)")
                return res
            if size == 0 or not stat.S_ISREG(st.st_mode):
                return res
            with self._big if size > BIG else contextlib.nullcontext():
                with open(path, "rb", buffering=0) as f:
                    data = f.read()         # surtout pas read(MAX_SIZE) : Windows préparait 200 Mo de mémoire pour chaque petit fichier
                malicious = self._analyse(res, path, data)
                del data
        except (OSError, ValueError, MemoryError) as e:
            res["verdict"] = ERROR; res["reasons"].append(str(e) or type(e).__name__)
            return res

        if (force_vt or self.settings["use_vt"]) and self.settings["vt_key"] and not malicious and res["score"] > 0:
            vt = self.vt_lookup(res["sha256"])      # None : hors ligne, ou pas de réponse
            if vt:
                n, label = vt
                res["reasons"].append(f"VirusTotal : {n} moteurs positifs" + (f" ({label})" if label else ""))
                if n >= 3:
                    malicious.append(f"VirusTotal : {label or f'{n} détections'}")
            else:
                res["partial"] = True               # la question sera reposée

        if malicious:
            res["verdict"] = MALWARE
            res["threat"] = malicious[0].split(" : ", 1)[-1]
            res["reasons"] = malicious + res["reasons"]
        elif res["score"] >= self.settings.threshold:
            res["verdict"] = SUSPECT
            res["threat"] = "Heuristique"
        return res

    def _analyse(self, res, path, data):
        """Présente le même contenu, lu une seule fois, à chaque moteur. Complète `res` ; renvoie les détections certaines."""
        malicious = []
        sha = res["sha256"] = hashlib.sha256(data).hexdigest()
        if sha in self.bad_hashes:
            malicious.append(f"Signature : {self.bad_hashes[sha]}")
        elif self.hashdb.has_sha256(sha) or self.hashdb.n_md5 and self.hashdb.has_md5(hashlib.md5(data, usedforsecurity=False).hexdigest()):
            malicious.append("Signature : malware connu (base Malryx)")
        self._yara(res, malicious, data)
        if data[:2] == b"PK" and path.suffix.lower() in (".apk", ".jar", ".xapk", ".aab"):
            self._inner_code(res, malicious, data)
        if self.clamav and self.settings["clamav"]:
            name, answered = self.clamav.check(data)
            res["clam"] = answered
            if name:
                malicious.append(f"ClamAV : {name}")
            elif not answered and self.clamav.ready:
                res["partial"] = True
        s, r = self._heuristics(path, data[:2 * 1024 * 1024])
        res["score"] += s
        res["reasons"] += r
        return malicious
