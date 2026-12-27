"""Moteur ClamAV embarqué : démon clamd local (TCP 127.0.0.1) + mises à jour freshclam.

clamd charge les signatures une seule fois en mémoire (~1,2 Go) : ensuite chaque fichier est analysé en
quelques millisecondes via le protocole INSTREAM.

Fiabilité sous Windows :
  • chemins en ASCII pur (paths.clam_home) : clamd lit ses chemins en « ANSI », un nom d'utilisateur
    accentué l'empêchait d'ouvrir sa configuration et ses bases ;
  • bases vérifiées avant le chargement (en-tête + MD5 signé par Cisco) : une base tronquée ou corrompue
    est retirée et remplacée par celle embarquée dans l'application ;
  • chargement sans délai bloquant (un vieux PC peut mettre plusieurs minutes), second essai automatique,
    redémarrage si clamd s'arrête, cause précise de chaque échec (DLL, mémoire, base, port…) ;
  • autotest : après chaque démarrage, le fichier de test EICAR (en mémoire) doit être détecté.
"""
import hashlib
import json
import os
import queue
import shutil
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from . import paths
from .paths import IS_WIN, clam_dir, clam_home, find_tool, resource

NO_WINDOW = 0x08000000 if IS_WIN else 0
CHUNK = 1024 * 1024
STREAM_MAX = 200 * 1024 * 1024          # = StreamMaxLength : au-delà, clamd refuse le flux
LOAD_TIMEOUT = 900                      # un vieux PC à disque dur peut mettre plusieurs minutes
STALL = 180                             # secondes sans aucune donnée reçue : la mise à jour est abandonnée
RAM_NEEDED = 1.3e9
DLL_ERRORS = {0xC0000135, 0xC000007B, 0xC0000142, 0xC0000139}


def eicar_bytes():
    """Fichier de test antivirus standard, reconstitué en mémoire (jamais écrit sur le disque, jamais
    présent d'un seul tenant dans l'application)."""
    return "".join(["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"]).encode()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def available_ram():
    try:
        import psutil
        vm = psutil.virtual_memory()
        return vm.available, vm.total
    except Exception:
        return None, None


def check_cvd(path, deep=True):
    """None si la base est saine, sinon la raison. .cvd : MD5 du contenu comparé à celui de l'en-tête
    (lui-même signé par Cisco-Talos) ; .cld (mise à jour incrémentale) : en-tête seulement."""
    path = Path(path)
    try:
        size = path.stat().st_size
        if size < 1024:
            return "fichier tronqué"
        with open(path, "rb") as f:
            head = f.read(512)
            if not head.startswith(b"ClamAV-VDB:"):
                return "en-tête ClamAV absent (fichier tronqué ou remplacé)"
            fields = head.decode("ascii", "replace").split(":")
            if len(fields) < 6 or not fields[2].strip().isdigit():
                return "en-tête illisible"
            if deep and path.suffix.lower() == ".cvd":
                md5 = hashlib.md5(usedforsecurity=False)
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    md5.update(chunk)
                if md5.hexdigest() != fields[5].strip().lower():
                    return "contenu altéré (téléchargement incomplet ?)"
    except OSError as e:
        return f"illisible ({e.strerror or e})"
    return None


def cvd_header(path):
    try:
        with open(path, "rb") as f:
            h = f.read(512).decode("ascii", "replace").split(":")
        return {"version": int(h[2]), "signatures": int(h[3]), "date": h[1].strip()}
    except (OSError, ValueError, IndexError):
        return None


class ClamAV:
    def __init__(self, log=print):
        self.log = log
        self.db_dir = clam_dir("clamav-db")
        self.proc = None
        self.port = None
        self.state = "arrêté"  # arrêté / chargement / prêt / indisponible / erreur
        self.last_error = None
        self.version = None
        self.eicar = None        # nom de la détection du fichier de test après le dernier démarrage
        self.load_seconds = None
        self.loading_since = None
        self.db_notes = []
        self._ever_ready = False
        self._launched = False
        self._abort = False
        self._closed = False
        self._restarts = []
        self._loaded_key = None         # bases chargées en mémoire par clamd
        self._start_lock = threading.Lock()

    # ---------- informations ----------
    @property
    def clamd(self):
        return find_tool("clamd", "clamav")

    @property
    def freshclam(self):
        return find_tool("freshclam", "clamav")

    @property
    def log_file(self):
        return clam_dir("clamd.log")

    @property
    def console_file(self):
        return clam_dir("clamd-console.log")

    def has_db(self):
        return any(self.db_dir.glob("*.c[vl]d")) or any(self.db_dir.glob("*.hdb"))

    def db_key(self):
        """Change à chaque mise à jour des bases."""
        out = []
        for f in sorted(self.db_dir.glob("*.*")):
            if f.suffix in (".cvd", ".cld", ".cud", ".hdb", ".hsb", ".ndb", ".ldb", ".yar", ".yara", ".fp", ".sfp", ".ign2"):
                try:
                    st = f.stat()
                    out.append((f.name, st.st_size, st.st_mtime_ns))
                except OSError:
                    continue
        return out

    def db_info(self):
        files = list(self.db_dir.glob("*.c[vl]d"))
        if not files:
            return "aucune signature"
        newest = max(f.stat().st_mtime for f in files)
        size = sum(f.stat().st_size for f in files) / 1e6
        return f"{len(files)} bases, {size:.0f} Mo, mises à jour le {datetime.fromtimestamp(newest):%d/%m/%Y %H:%M}"

    @property
    def ready(self):
        return self.state == "prêt"

    @property
    def busy(self):
        return self._start_lock.locked()

    def status_text(self):
        """Phrase courte pour l'interface."""
        if self.state == "prêt":
            return f"Actif · {self.version or 'ClamAV'}" + ("" if self.eicar else " · autotest EICAR non concluant")
        if self.state == "chargement":
            since = f" depuis {time.time() - self.loading_since:.0f} s" if self.loading_since else ""
            return f"Chargement des signatures en mémoire{since}…"
        if self.state in ("erreur", "indisponible") and self.last_error:
            return f"{self.state.capitalize()} : {self.last_error}"
        return self.state.capitalize()

    # ---------- bases ----------
    def check_db(self):
        """Vérifie les bases avant le chargement. Une base abîmée est retirée ; une base indispensable qui manque
        est réinstallée depuis l'application. Retourne la liste des corrections effectuées."""
        notes = []
        cache_file = clam_dir("clamav-verif.json")
        try:
            cache = json.loads(cache_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cache = {}
        for f in sorted(self.db_dir.glob("*.c[vl]d")):
            try:
                st = f.stat()
            except OSError:
                continue
            key = f"{st.st_size}:{int(st.st_mtime)}"
            if cache.get(f.name) == key:
                continue
            why = check_cvd(f)
            if why:
                notes.append(f"{f.name} retirée : {why}")
                cache.pop(f.name, None)
                try:
                    f.unlink()
                except OSError:
                    notes.append(f"{f.name} : suppression impossible (fichier verrouillé)")
            else:
                cache[f.name] = key
        for stem in ("main", "daily", "bytecode"):           # .cvd et .cld de la même base : on garde la plus récente
            cvd, cld = self.db_dir / f"{stem}.cvd", self.db_dir / f"{stem}.cld"
            if cvd.exists() and cld.exists():
                old = cld if paths._cvd_version(cvd) >= paths._cvd_version(cld) else cvd
                try:
                    old.unlink()
                    notes.append(f"{old.name} retirée (doublon plus ancien)")
                except OSError:
                    pass
        emb = resource("vendor", "clamav-db")
        for stem in ("main", "daily", "bytecode"):
            src = emb / f"{stem}.cvd"
            if not (self.db_dir / f"{stem}.cvd").exists() and not (self.db_dir / f"{stem}.cld").exists() and src.exists():
                bad = check_cvd(src)
                if bad:
                    notes.append(f"{stem}.cvd embarquée dans l'application endommagée ({bad}) : réinstallez Malryx")
                elif paths._copy(src, self.db_dir / f"{stem}.cvd"):
                    notes.append(f"{stem}.cvd réinstallée depuis l'application")
                    st = (self.db_dir / f"{stem}.cvd").stat()
                    cache[f"{stem}.cvd"] = f"{st.st_size}:{int(st.st_mtime)}"
        for p in list(self.db_dir.glob("*.malryx-new")) + list(self.db_dir.glob("*.tmp")):
            try:
                p.unlink()
            except OSError:
                pass
        try:
            cache_file.write_text(json.dumps(cache), encoding="utf-8")
        except OSError:
            pass
        for n in notes:
            self.log(f"[ClamAV] {n}")
        self.db_notes = notes
        return notes

    # ---------- démon ----------
    def _write_conf(self):
        tmp = clam_dir("tmp")
        for old in tmp.glob("*"):          # fichiers temporaires laissés par un arrêt brutal
            try:
                if old.is_dir():
                    shutil.rmtree(old, ignore_errors=True)
                else:
                    old.unlink()
            except OSError:
                pass
        lines = [
            f'DatabaseDirectory "{self.db_dir}"',
            f'TemporaryDirectory "{tmp}"',
            "TCPSocket %d" % self.port,
            "TCPAddr 127.0.0.1",
            "Foreground yes",
            "StreamMaxLength 200M",
            "MaxFileSize 200M",
            "MaxScanSize 400M",
            "MaxThreads 12",                    # créés seulement au besoin : l'analyse en utilise jusqu'à 8
            "ConcurrentDatabaseReload no",      # pas de second jeu de signatures en mémoire pendant une mise à jour
            f'LogFile "{self.log_file}"',
            "LogFileMaxSize 5M",
            "LogFileUnlock yes",                # un clamd orphelin ne bloque plus le démarrage
            "LogTime yes",
        ]
        text = "\n".join(lines) + "\n"
        conf = clam_dir("clamd.conf")
        conf.write_text(text, encoding="ascii" if text.isascii() else ("mbcs" if IS_WIN else "utf-8"), errors="replace")
        return conf

    def start(self, wait=True, timeout=LOAD_TIMEOUT):
        """Démarre clamd et attend qu'il ait chargé ses signatures. Retourne True si ClamAV est prêt."""
        if self._closed:
            return False
        with self._start_lock:
            self._abort = False
            try:
                return self._start(wait, timeout)
            except Exception as e:      # jamais d'exception vers l'appelant (thread d'initialisation)
                self.state, self.last_error = "erreur", f"{type(e).__name__}: {e}"
                self.log(f"[ClamAV] erreur inattendue : {self.last_error}")
                return False
            finally:
                self.loading_since = None

    def start_async(self, on_done=None, timeout=LOAD_TIMEOUT):
        """Démarrage en arrière-plan : l'application reste utilisable pendant le chargement."""
        def run():
            ok = self.start(timeout=timeout)
            if on_done:
                try:
                    on_done(ok)
                except Exception:
                    pass
        self.state = "chargement" if self.clamd and self.state != "prêt" else self.state
        t = threading.Thread(target=run, daemon=True, name="clamav-start")
        t.start()
        return t

    def _start(self, wait, timeout):
        self.last_error, self.eicar = None, None
        if not self.clamd:
            self.state, self.last_error = "indisponible", "moteur ClamAV absent de cette version"
            self.log("[ClamAV] moteur non embarqué dans cette version")
            return False
        self.check_db()
        if not self.has_db():
            self.state = "indisponible"
            self.last_error = "aucune base de signatures ClamAV" + (f" ({'; '.join(self.db_notes)})" if self.db_notes else "")
            self.log(f"[ClamAV] {self.last_error} : importez un pack de signatures ou mettez à jour en ligne")
            return False
        self.stop(keep_state=True)
        self._abort = False
        self._kill_stale()
        free, total = available_ram()
        if free is not None and free < RAM_NEEDED:
            self.log(f"[ClamAV] attention : {free / 1e9:.1f} Go de mémoire libre sur {total / 1e9:.1f} Go ; "
                     "le chargement des signatures demande environ 1,2 Go")
        for attempt in (1, 2):
            ok, fatal = self._try_start(wait, timeout)
            if ok:
                if wait:
                    self._verify()
                return True
            if fatal or self._abort or attempt == 2:
                break
            # second essai : bases d'origine si le journal accuse les bases, nouveau port dans tous les cas
            if self._db_blamed() and paths.restore_embedded_clamav_db(self.db_dir, self.log):
                self.check_db()
            else:
                self.log("[ClamAV] nouvel essai…")
            time.sleep(2)
        if self._abort:
            self.state = "arrêté"
            return False
        self.state = "erreur"
        return False

    def _try_start(self, wait, timeout):
        """Un lancement de clamd. Retourne (prêt, inutile_de_réessayer)."""
        self.port, key = _free_port(), self.db_key()
        conf = self._write_conf()
        for f in (self.log_file,):                          # journal de ce démarrage uniquement
            try:
                if f.exists():
                    os.replace(f, f.with_suffix(".log.1"))
            except OSError:
                pass
        self.state, self.loading_since, self._launched = "chargement", time.time(), True
        self.log("[ClamAV] chargement des signatures en mémoire…")
        try:
            with open(self.console_file, "wb") as con:
                self.proc = subprocess.Popen([self.clamd, f"--config-file={conf}"], stdin=subprocess.DEVNULL, stdout=con,
                                             stderr=subprocess.STDOUT, cwd=str(Path(self.clamd).parent),
                                             creationflags=NO_WINDOW)
        except OSError as e:
            self.last_error = f"Windows refuse de lancer clamd.exe : {e}"
            if getattr(e, "winerror", None) in (225, 1260, 4551):
                self.last_error += " (bloqué par un antivirus, une stratégie de groupe ou Smart App Control)"
            self.log(f"[ClamAV] {self.last_error}")
            return False, True
        try:
            clam_dir("clamd.pid").write_text(str(self.proc.pid))
        except OSError:
            pass
        if not wait:
            return True, False
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self._abort:
                self._kill()
                return False, True
            code = self.proc.poll()
            if code is not None:
                self.last_error = self._explain(code)
                self.log(f"[ClamAV] clamd s'est arrêté : {self.last_error}")
                return False, (code & 0xFFFFFFFF) in DLL_ERRORS
            if self._command(b"zPING\0", timeout=2) == "PONG":
                self.version = self._command(b"zVERSION\0")
                self.state, self._ever_ready, self._loaded_key = "prêt", True, key
                self.load_seconds = time.time() - t0
                self.log(f"[ClamAV] prêt en {self.load_seconds:.0f} s – {self.version}")
                return True, False
            time.sleep(1)
        self.last_error = (f"clamd n'a pas fini de charger les signatures en {f'{timeout // 60} min' if timeout >= 120 else f'{timeout} s'} "
                           "(PC très lent ou mémoire saturée)")
        self.log(f"[ClamAV] {self.last_error}")
        self._kill()
        return False, True

    def _verify(self):
        """Autotest : le fichier de test EICAR, envoyé en mémoire, doit être détecté."""
        self.eicar = self.scan_data(eicar_bytes())
        if self.eicar:
            self.log(f"[ClamAV] autotest réussi : fichier de test EICAR détecté ({self.eicar})")
        else:
            self.log("[ClamAV] attention : le fichier de test EICAR n'est pas détecté (bases incomplètes ?)")

    def _kill_stale(self):
        """Arrête un clamd resté orphelin après un plantage (il garde ~1 Go de mémoire et verrouille ses DLL) :
        celui du fichier pid, ou tout clamd lancé depuis les dossiers de Malryx (ancien ou nouvel emplacement)."""
        def norm(x):
            try:
                return os.path.normcase(os.path.realpath(x)) if x else ""
            except (OSError, ValueError):
                return os.path.normcase(x or "")
        roots = tuple(r for r in {norm(str(paths.data_dir())), norm(str(clam_home()))} if r)
        pidfiles = [clam_dir("clamd.pid"), paths.data_dir("clamd.pid")]
        try:
            import psutil
            pids = set()
            for pidf in pidfiles:
                try:
                    pids.add(int(pidf.read_text().strip()))
                except (OSError, ValueError):
                    pass
            for p in psutil.process_iter(["pid", "name", "exe"]):
                exe = norm(p.info["exe"])
                if "clamd" in (p.info["name"] or "").lower() and exe and exe.startswith(roots):
                    pids.add(p.info["pid"])
            for pid in pids:
                try:
                    p = psutil.Process(pid)
                    if "clamd" in p.name().lower() and pid != os.getpid():
                        p.kill()
                        p.wait(5)
                        self.log(f"[ClamAV] clamd orphelin arrêté (pid {pid})")
                except (psutil.Error, OSError):
                    pass
        except Exception:
            pass
        for pidf in pidfiles:
            try:
                pidf.unlink(missing_ok=True)
            except OSError:
                pass

    def _log_tail(self, n=6):
        """Dernières lignes utiles des journaux de clamd (sans les résultats d'analyse)."""
        lines = []
        for f in (self.console_file, self.log_file):
            try:
                lines += [l.strip() for l in f.read_text(encoding="utf-8", errors="replace").splitlines()
                          if l.strip() and "instream(" not in l and "SelfCheck" not in l and not l.strip().startswith("+++")]
            except OSError:
                pass
        errors = [l for l in lines if any(k in l.lower() for k in ("error", "warning", "can't", "cannot", "failed"))]
        return (errors or lines)[-n:]

    def _db_blamed(self):
        text = " ".join(self._log_tail(12)).lower()
        return any(k in text for k in ("malformed", "cvdverify", "cvdload", "tgzload", "untgz", "database integrity",
                                        "can't load", "cl_load", "loaddbdir", "verification", "md5"))

    def _explain(self, code):
        """Traduit l'arrêt de clamd en cause compréhensible (+ fin de son journal)."""
        code = code & 0xFFFFFFFF if code is not None else 0
        known = {
            0xC0000135: "une DLL est introuvable (runtime Visual C++ 2015-2022 x64 absent du dossier de ClamAV)",
            0xC000007B: "DLL incompatible 32/64 bits dans le dossier de ClamAV",
            0xC0000142: "une DLL n'a pas pu s'initialiser",
            0xC0000139: "fonction absente d'une DLL (version de Windows ou de DLL trop ancienne)",
            0xC0000005: "violation d'accès dans clamd",
            0xC0000017: "mémoire insuffisante pour charger les signatures (~1,2 Go nécessaires)",
            0xC0000409: "arrêt de sécurité de clamd (débordement détecté)",
        }
        tail = self._log_tail()
        low = " ".join(tail).lower()
        why = known.get(code)
        if why is None:
            for keys, text in (
                    (("can't allocate", "out of memory", "cl_emem", "not enough memory"),
                     "mémoire insuffisante pour charger les signatures (~1,2 Go nécessaires)"),
                    (("malformed", "cl_emalfdb", "can't load", "verification", "md5 verification"),
                     "base de signatures endommagée ou refusée"),
                    (("bind", "address already in use", "10048", "10013"), "port local occupé ou réservé"),
                    (("can't open config", "parse error", "unknown option"), "configuration refusée par clamd"),
                    (("can't open", "no such file", "can't access"), "un dossier ou un fichier de ClamAV est inaccessible"),
                    (("temporary",), "dossier temporaire de ClamAV inaccessible")):
                if any(k in low for k in keys):
                    why = text
                    break
        why = why or f"arrêt inattendu (code 0x{code:08X})"
        if tail:
            why += " – journal : " + " | ".join(tail[-3:])
        return why

    def _kill(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.kill()
                self.proc.wait(5)
            except Exception:
                pass

    def stop(self, keep_state=False):
        self._abort = True
        if self.proc and self.proc.poll() is None:
            self._command(b"zSHUTDOWN\0", timeout=2)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self._kill()
        self.proc = None
        if not keep_state and self.state != "indisponible":
            self.state = "arrêté"

    def shutdown(self):
        """Fermeture de l'application : aucun redémarrage ne doit suivre."""
        self._closed = True
        self.stop()

    def ensure_running(self, on_done=None):
        """Appelé chaque minute : relance clamd s'il s'est arrêté après avoir fonctionné (3 fois par heure au plus)."""
        if self._closed or self.busy or not self._ever_ready or self.proc is None or self.proc.poll() is None:
            return False
        code = self.proc.returncode
        now = time.time()
        self._restarts = [t for t in self._restarts if now - t < 3600]
        why = self._explain(code)
        if len(self._restarts) >= 3:
            self.state, self.last_error = "erreur", f"clamd s'arrête sans cesse : {why}"
            self.proc = None
            self.log(f"[ClamAV] {self.last_error}")
            if on_done:
                on_done(False)
            return False
        self._restarts.append(now)
        self.log(f"[ClamAV] clamd s'est arrêté ({why}) : redémarrage")
        self.proc = None
        self.start_async(on_done)
        return True

    def _check_alive(self):
        if self.state == "prêt" and self.proc is not None and self.proc.poll() is not None:
            self.state = "erreur"
            self.last_error = "clamd s'est arrêté : " + self._explain(self.proc.returncode)
            self.log(f"[ClamAV] {self.last_error}")

    def _command(self, cmd, timeout=10):
        if not self.port:
            return None
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as s:
                s.sendall(cmd)
                return self._recv(s)
        except OSError:
            return None

    @staticmethod
    def _recv(s):
        data = b""
        while not data.endswith(b"\0"):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.rstrip(b"\0").decode("utf-8", "ignore").strip()

    # ---------- analyse ----------
    def discreet(self, on):
        """Pendant une analyse, ClamAV laisse passer d'abord les programmes ouverts : l'ordinateur reste fluide (Windows)."""
        proc = self.proc
        if IS_WIN and proc is not None:
            import psutil
            try:
                psutil.Process(proc.pid).nice(psutil.BELOW_NORMAL_PRIORITY_CLASS if on else psutil.NORMAL_PRIORITY_CLASS)
            except psutil.Error:
                pass

    def _instream(self, data):
        with socket.create_connection(("127.0.0.1", self.port), timeout=120) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)     # sinon Windows peut retenir les petits envois jusqu'à 0,2 s
            head, view = b"zINSTREAM\0", memoryview(data)
            for i in range(0, len(view), CHUNK):
                chunk = view[i:i + CHUNK]
                s.sendall(head + struct.pack("!L", len(chunk))); s.sendall(chunk); head = b""
            s.sendall(head + struct.pack("!L", 0))
            return self._recv(s)

    @staticmethod
    def _found(resp):
        if resp and resp.endswith("FOUND"):
            return resp.split(":", 1)[-1].replace("FOUND", "").strip()
        return None

    def check(self, data):
        """Renvoie (nom de la menace ou None, ClamAV a-t-il vraiment répondu ?) : une panne ou un délai dépassé ne doit
        jamais passer pour « fichier sain »."""
        if not self.ready:
            return None, False
        if len(data) > STREAM_MAX:          # trop gros pour ClamAV, aujourd'hui comme demain : les autres moteurs décident
            return None, True
        try:
            resp = self._instream(data)
        except OSError:
            self._check_alive()
            return None, False
        return self._found(resp), bool(resp) and resp.endswith(("OK", "FOUND"))

    def scan_data(self, data):
        return self.check(data)[0]

    # ---------- autotest et rapport ----------
    def deps(self, strict=False):
        from . import pecheck
        exe = self.clamd
        if not exe:
            return {"ok": False, "erreur": "clamd absent"}
        if not IS_WIN:
            return {"ok": True, "erreur": None, "fichiers": 0, "architectures": {}, "manquantes": {}, "système": [],
                    "mauvaise architecture": [], "illisibles": [], "non vérifié": "hors Windows"}
        return pecheck.check_folder(Path(exe).parent, strict=strict)

    def report(self, strict=False):
        """État complet de ClamAV (interface « Tester ClamAV », diagnostic, autotest du build)."""
        from . import pecheck
        free, total = available_ram()
        bases = {}
        for f in sorted(self.db_dir.glob("*.c[vl]d")) + sorted(self.db_dir.glob("*.hdb")):
            h = cvd_header(f) if f.suffix != ".hdb" else None
            bases[f.name] = (f"version {h['version']}, {h['signatures']:,} signatures, {h['date']}".replace(",", " ")
                             if h else f"{f.stat().st_size / 1e6:.1f} Mo")
        d = self.deps(strict=strict)
        rep = {
            "état": self.state,
            "erreur": self.last_error,
            "moteur": self.version or self.clamd or "absent",
            "dossier": str(clam_home()) + (" (dossier de secours compatible)" if str(clam_home()) != str(paths.data_dir()) else ""),
            "dépendances": pecheck.summary(d) if "non vérifié" not in d else "non vérifiées (hors Windows)",
            "dépendances ok": d.get("ok", False),
            "bases": bases or "aucune",
            "corrections": self.db_notes or "aucune",
            "mémoire": (f"{free / 1e9:.1f} Go libres sur {total / 1e9:.1f} Go" + (" – INSUFFISANT" if free < RAM_NEEDED else ""))
                       if free else "inconnue",
            "chargement": f"{self.load_seconds:.0f} s" if self.load_seconds else "-",
        }
        if self.ready:
            det = self.scan_data(eicar_bytes())
            self.eicar = det or self.eicar
            rep["test EICAR (en mémoire)"] = det or "NON DÉTECTÉ"
        rep["journal"] = (self._log_tail(8) or "vide") if self._launched else "clamd non lancé"
        if not rep["erreur"]:
            del rep["erreur"]
        rep["ok"] = self.ready and bool(rep.get("test EICAR (en mémoire)")) and rep["test EICAR (en mémoire)"] != "NON DÉTECTÉ"
        return rep

    def advice(self):
        """Conseil pratique selon la cause de l'échec."""
        e = (self.last_error or "").lower()
        if "dll" in e:
            return "Installez le « Visual C++ Redistributable 2015-2022 x64 » de Microsoft (ou réinstallez Malryx)."
        if "mémoire" in e:
            return "Fermez des applications (navigateur…) puis cliquez sur « Redémarrer ClamAV »."
        if "base" in e or "signature" in e:
            return "Importez un pack de signatures récent (Réglages → Connexion et signatures) ou réinstallez Malryx."
        if "bloqué" in e or "refuse" in e:
            return "Autorisez Malryx dans votre antivirus / Smart App Control, puis redémarrez ClamAV."
        if "port" in e:
            return "Cliquez sur « Redémarrer ClamAV » (un nouveau port sera choisi)."
        return "Cliquez sur « Redémarrer ClamAV » ; si le problème persiste, lancez « Malryx – Diagnostic »."

    # ---------- mise à jour ----------
    def update(self, on_line=None):
        if not self.freshclam:
            return False, "freshclam non embarqué"
        conf = clam_dir("freshclam.conf")
        text = "\n".join([
            f'DatabaseDirectory "{self.db_dir}"',
            f'UpdateLogFile "{clam_dir("freshclam.log")}"',
            "LogFileMaxSize 2M",
            "DatabaseMirror database.clamav.net",
            "DNSDatabaseInfo no",          # pas de requête DNS TXT : vérification directe en HTTPS
            "ConnectTimeout 30",
            "ReceiveTimeout 0",
            "Checks 0",
        ]) + "\n"
        conf.write_text(text, encoding="ascii" if text.isascii() else ("mbcs" if IS_WIN else "utf-8"), errors="replace")
        cmd = [self.freshclam, f"--config-file={conf}", f"--datadir={self.db_dir}", "--stdout"]
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True,
                                 encoding="utf-8", errors="ignore", cwd=str(Path(self.freshclam).parent),
                                 creationflags=NO_WINDOW)
        except OSError as e:
            return False, str(e)
        lines = queue.Queue()

        def read():
            for line in p.stdout:
                lines.put(line.strip())
            lines.put(None)
        threading.Thread(target=read, daemon=True, name="freshclam").start()
        out, size, alive = [], 0, time.monotonic()
        try:
            while True:
                try:
                    line = lines.get(timeout=1)
                except queue.Empty:         # rien n'est affiché pendant un gros téléchargement : on suit la taille des fichiers reçus
                    now = self._incoming()
                    if now != size:
                        size, alive = now, time.monotonic()
                    elif time.monotonic() - alive > STALL:
                        return False, "\n".join(out[-4:] + ["les serveurs de ClamAV ne répondent plus"])
                    if on_line:             # peut lever Stopped : l'annulation est prise en compte tout de suite
                        on_line(f"Signatures ClamAV : {size / 1e6:.0f} Mo reçus" if size else out[-1] if out else "Connexion aux serveurs de ClamAV…")
                    continue
                if line is None:
                    break
                if line:
                    out.append(line); alive = time.monotonic()
                    if on_line:
                        on_line(line)
            p.wait()
        finally:
            if p.poll() is None:
                p.kill(); p.wait()
                for d in self.db_dir.glob("tmp.*"):
                    shutil.rmtree(d, ignore_errors=True)
        return p.returncode in (0, 1) and self.has_db(), "\n".join(out[-5:])        # 1 = déjà à jour

    def _incoming(self):
        """Octets déjà reçus par freshclam dans son dossier temporaire."""
        n = 0
        for f in self.db_dir.glob("tmp.*/*"):
            try:
                n += f.stat().st_size
            except OSError:
                continue
        return n

    def reload_or_start(self):
        """Après une mise à jour. Des bases inchangées ne sont pas relues : cela occupait le processeur une minute par jour,
        deux fois de suite, pendant laquelle ClamAV ne répondait plus."""
        if self.busy:          # chargement déjà en cours : clamd relira ses bases de lui-même (SelfCheck)
            return True
        if self.ready:
            if self.db_key() != self._loaded_key:
                self.check_db()
                self._loaded_key = self.db_key()
                self._command(b"zRELOAD\0")
            return True
        return self.start()
