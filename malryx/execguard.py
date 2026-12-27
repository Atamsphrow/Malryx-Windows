"""Protection à l'exécution + anti-exploit comportemental.

Deux modes :
- Pilote noyau Malryx chargé (voir driver/) : Windows demande l'avis de Malryx AVANT de créer
  chaque processus ; s'il est malveillant, la création est refusée (STATUS_ACCESS_DENIED).
- Sans pilote : chaque nouveau processus est détecté en ~30 ms, SUSPENDU immédiatement,
  analysé, puis tué (et mis en quarantaine) ou relancé. Les verdicts sont mis en cache :
  un fichier déjà analysé au téléchargement est bloqué instantanément.

Les règles anti-exploit bloquent les chaînes d'attaque classiques : document Office/PDF qui
lance un interpréteur, PowerShell encodé, LOLBins (mshta, regsvr32, certutil…), suppression
des sauvegardes par un ransomware, désactivation de Defender.
"""
import os
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import quarantine, winsys
from .engine import MALWARE, SUSPECT

try:
    import psutil
except ImportError:
    psutil = None

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe",
          "visio.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe", "foxitreader.exe", "wordpad.exe",
          "hwp.exe", "eqnedt32.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "iexplore.exe", "vivaldi.exe"}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "msbuild.exe", "installutil.exe",
          "schtasks.exe", "bash.exe", "curl.exe"}
# outils système détournés par les malwares / ransomwares : leur ligne de commande est toujours vérifiée
LOLBINS = {"vssadmin.exe", "wbadmin.exe", "bcdedit.exe", "wevtutil.exe", "netsh.exe", "reg.exe", "sc.exe",
           "net.exe", "net1.exe", "taskkill.exe", "icacls.exe", "takeown.exe", "fsutil.exe", "cipher.exe",
           "bash", "sh", "dash"}
WATCH = SHELLS | LOLBINS
SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe", "cmd.exe"}
SCRIPT_EXT = (".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd")

# Chaque règle : des motifs qui doivent se suivre dans la commande, chacun cherché une seule fois après le précédent. En une seule
# expression (« certutil.*-urlcache.*http »), une commande piégée de 32 000 caractères figeait Malryx deux minutes.
_PS = r"\b(powershell|pwsh)\b"
RULES = [
    ((_PS, r"\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[a-z0-9+/=]{80,}"),
     "PowerShell avec commande encodée (dissimulation)", 50),
    ((_PS, r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer"),
     "PowerShell télécharge du code", 35),
    ((_PS, r"invoke-expression|\biex\b"), "PowerShell exécute du code dynamique", 30),
    ((_PS, r"\s[-/]w(i[a-z]{0,10})?\s+(h[a-z]{0,5}|1)\b"), "PowerShell en fenêtre cachée", 15),
    ((r"\bmshta(\.exe)?[\"']?\s+[\"']?(https?:|javascript:|vbscript:)",), "mshta exécute du code distant", 80),
    ((r"\bregsvr32\b", r"[-/]i:\s*https?:"), "regsvr32 charge un script distant (Squiblydoo)", 80),
    ((r"\brundll32\b", r"javascript:|mshtml,runhtmlapplication"), "rundll32 exécute du JavaScript", 80),
    ((r"\bcertutil\b", r"[-/](urlcache|verifyctl)\b", r"https?:"), "certutil télécharge un fichier", 60),
    ((r"\bcertutil\b", r"[-/]decode(hex)?\b"), "certutil décode une charge cachée", 40),
    ((r"\bbitsadmin\b", r"/(transfer|addfile)\b"), "bitsadmin télécharge un fichier", 45),
    ((r"\bvssadmin\b", r"\bdelete\s+shadows"), "suppression des clichés instantanés (ransomware)", 90),
    ((r"\bwmic\b", r"\bshadowcopy\b", r"\bdelete\b"), "suppression des clichés instantanés (ransomware)", 90),
    ((r"\bwin32_shadowcopy\b", r"\bdelete\b|\bremove-(wmi|cim)"), "suppression des clichés instantanés (ransomware)", 90),
    ((r"\bbcdedit\b", r"recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures"), "désactivation de la récupération Windows (ransomware)", 90),
    ((r"\bwbadmin\b", r"\bdelete\s+(catalog|systemstatebackup|backup)"), "suppression des sauvegardes (ransomware)", 90),
    ((r"set-mppreference", r"-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)[\s:]+(\$?true|1)\b"),
     "désactivation de Windows Defender", 90),
    ((r"(add|set)-mppreference", r"-exclusion(path|process|extension)"), "ajout d'une exclusion Windows Defender", 60),
    ((r"\bwevtutil(\.exe)?[\"']?\s+(cl|clear-log)\b",), "effacement des journaux Windows", 60),
    ((r"\bnetsh\b", r"advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable"), "désactivation du pare-feu", 70),
    ((r"\breg(\.exe)?[\"']?\s+add\s", r"\\(run|runonce)\b", r"\\(appdata|temp|public|programdata)\\"),
     "persistance au démarrage depuis un dossier temporaire", 45),
    ((r"\bschtasks\b", r"/create\b", r"\\(appdata|temp|public)\\"), "tâche planifiée depuis un dossier temporaire", 45),
]
_RULES = [(tuple(re.compile(p, re.I) for p in steps), label, pts) for steps, label, pts in RULES]


def suspicious(cmd):
    """[(explication, points)] : techniques d'attaque reconnues dans une ligne de commande."""
    found = []
    for steps, label, pts in _RULES:
        pos = 0
        for rx in steps:
            m = rx.search(cmd, pos)
            if not m:
                break
            pos = m.end()
        else:
            if label not in [x for x, _ in found]:
                found.append((label, pts))
    return found


_ARG = re.compile(r'"([^"]+)"|([^\s"]+)')
_SCRIPT = re.compile("(?:" + "|".join(re.escape(e) for e in SCRIPT_EXT) + r")\b", re.I)


def scripts(cmd, limit=200):
    """Scripts nommés dans une ligne de commande : « wscript "C:\\Mes documents\\x.vbs" », « powershell "& 'C:\\x.ps1' -a" »."""
    for m in _ARG.finditer(cmd):
        end = max((x.end() for x in _SCRIPT.finditer(m.group(1) or m.group(2))), default=0)
        if end:
            arg = (m.group(1) or m.group(2))[:end]
            for name in dict.fromkeys((arg.lstrip(" '&("), arg.split()[-1].lstrip("'&("))):
                yield name
                limit -= 1
            if limit <= 0:
                return


# dossiers de Windows où n'importe quel programme peut écrire : ils n'inspirent aucune confiance
_OPEN = ("\\temp\\", "\\tasks\\", "\\tracing\\", "\\spool\\drivers\\color\\", "\\debug\\wia\\", "\\microsoft\\crypto\\rsa\\")
_TRUSTED = tuple({(os.environ.get(v) or d).lower().rstrip("\\") + "\\" for v, d in (
    ("SystemRoot", "c:\\windows"), ("ProgramFiles", "c:\\program files"), ("ProgramW6432", "c:\\program files"),
    ("ProgramFiles(x86)", "c:\\program files (x86)"))})


def trusted_location(exe):
    """Windows et Program Files : il faut déjà être administrateur pour y écrire, le programme n'est donc pas retenu à
    chaque lancement (l'analyse, elle, vérifie tous les processus actifs)."""
    low = (exe or "").lower()
    return low.startswith(_TRUSTED) and not any(d in low for d in _OPEN)


class ExecGuard:
    def __init__(self, engine, settings, emit):
        self.engine, self.settings, self.emit = engine, settings, emit
        self.stop_evt = threading.Event()
        self.running = False
        self.kernel = None
        self.held = {}              # processus suspendus le temps de leur analyse
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="execguard")
        self.my_pid = os.getpid()
        self.blocked = 0

    # ------------------------------------------------------------------ décision
    def decide(self, exe, cmdline="", parent_name="", parent_exe="", cwd=""):
        """Retourne (bloquer, résultat). Utilisé par le pilote noyau ET par la surveillance."""
        name = Path(exe).name.lower() if exe else (Path(cmdline.split()[0].strip('"')).name.lower() if cmdline.strip() else "")
        cmd = cmdline or ""
        score, reasons = 0, []

        if self.settings["behavior_guard"]:
            if parent_name in OFFICE and name in SHELLS:
                score += 90; reasons.append(f"{parent_name} (document Office/PDF) lance {name} : macro malveillante ou exploit")
            if parent_name in BROWSERS and name in {"mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe"}:
                score += 70; reasons.append(f"le navigateur {parent_name} lance {name} : exploit probable")
            for label, pts in suspicious(cmd):
                score += pts; reasons.append(label)

        res = None
        if self.settings["exec_guard"] and exe and os.path.isfile(exe) and not self.engine.is_excluded(exe):
            if not trusted_location(exe):
                res = self.engine.scan_file(exe)  # résultat en cache si déjà analysé au téléchargement
            # script lancé par un interpréteur : on analyse aussi le script
            if name in SCRIPT_HOSTS:
                for script in scripts(cmd):
                    script = os.path.join(cwd, script)
                    if os.path.isfile(script) and not self.engine.is_excluded(script):
                        sres = self.engine.scan_file(script)
                        if sres["verdict"] in (MALWARE, SUSPECT):
                            res = sres
                            if sres["verdict"] == SUSPECT:
                                score += sres["score"]; reasons += sres["reasons"]
                            break

        if res is None:
            res = {"path": exe or cmd, "sha256": None, "verdict": "OK", "score": 0, "reasons": [], "threat": None}
        res = dict(res)
        res["cmdline"] = cmd
        res["parent"] = parent_name
        if res["verdict"] == MALWARE:
            return True, res
        if score >= 60:
            res["verdict"] = MALWARE
            res["threat"] = "Exploit / comportement malveillant"
            res["reasons"] = reasons + [r for r in res.get("reasons", []) if r not in reasons]
            res["behavior"] = True
            return True, res
        return False, res

    # ------------------------------------------------------------------ réaction
    def _block(self, pid, res, killed_before_start=False):
        action = "création du processus refusée (pilote noyau)" if killed_before_start else "exécution bloquée"
        if not killed_before_start and psutil:
            try:
                p = psutil.Process(pid)
                procs = p.children(recursive=True) + [p]
                for c in procs:
                    c.kill()
                winsys.wait_exit(procs, 3)
            except psutil.NoSuchProcess:
                pass
            except psutil.AccessDenied:         # programme lancé en administrateur
                action = "détecté, mais Windows n'a pas laissé Malryx l'arrêter"
        # un interpréteur de Windows détourné (behavior) est seulement arrêté ; un fichier malveillant est aussi isolé
        file = None if res.get("behavior") else res.get("path")
        res["treated"] = not action.startswith("détecté")
        if file and os.path.isfile(file):
            if self.settings["auto_quarantine"]:
                try:
                    quarantine.quarantine(file, res)
                    action += " + quarantaine"
                    res["treated"] = True
                except (OSError, ValueError) as e:
                    action += f" (quarantaine impossible : {quarantine.explain(e)})"
                    res["treated"] = False
            else:
                res["treated"] = False
        self.blocked += 1
        res["action"] = action
        self.emit("exec_blocked", res)

    # ------------------------------------------------------------------ mode surveillance (sans pilote)
    def _needs_check(self, name, exe_low, parent_name):
        if parent_name in OFFICE or parent_name in BROWSERS and name in SHELLS:
            return True
        if name in WATCH:
            return self.settings["behavior_guard"]
        return self.settings["exec_guard"] and not trusted_location(exe_low)

    def _handle_pid(self, pid):
        try:
            p = psutil.Process(pid)
            if p.ppid() == self.my_pid:
                return
            exe = p.exe() or ""
            name = (p.name() or "").lower()
            try:
                parent = p.parent()
                parent_name = (parent.name() or "").lower() if parent else ""
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                parent_name = ""
            if not self._needs_check(name, exe.lower(), parent_name):
                return
            if self.stop_evt.is_set():
                return
            try:
                p.suspend()
                self.held[pid] = p
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            try:
                cmd = subprocess.list2cmdline(p.cmdline())      # les guillemets sont nécessaires : « Mon script.ps1 »
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                cmd = ""
            try:
                cwd = p.cwd() if name in SCRIPT_HOSTS else ""       # « wscript facture.vbs », lancé depuis Téléchargements
            except (psutil.Error, OSError):
                cwd = ""
            block, res = self.decide(exe, cmd, parent_name, cwd=cwd)
            if block:
                self._block(pid, res)
            elif res["verdict"] == SUSPECT:
                res["action"] = "autorisé (suspect)"
                self.emit("exec_suspect", res)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return
        except Exception as e:
            self.emit("log", f"Protection à l'exécution : erreur sur PID {pid} ({e})")
        finally:                    # quoi qu'il arrive, un programme non bloqué est relancé
            self._release(pid)

    def _release(self, pid):
        p = self.held.pop(pid, None)
        if p:
            try:
                p.resume()
            except (psutil.Error, OSError):
                pass

    def _loop(self, stop):
        known = set(psutil.pids())
        while not stop.wait(0.03):
            try:
                pids = set(psutil.pids())
            except Exception:
                stop.wait(0.5); continue
            for pid in pids - known:
                self.pool.submit(self._handle_pid, pid)
            known = pids

    # ------------------------------------------------------------------ pilote noyau
    def _kernel_decide(self, pid, ppid, path, cmd):
        if ppid == self.my_pid:          # clamd, freshclam, adb… lancés par Malryx lui-même
            return False
        parent_name = parent_exe = ""
        try:
            pp = psutil.Process(ppid)
            parent_name, parent_exe = (pp.name() or "").lower(), pp.exe() or ""
        except Exception:
            pass
        t0 = time.monotonic()
        block, res = self.decide(path, cmd, parent_name, parent_exe)
        if block:       # au-delà de 3 s le pilote n'attend plus la réponse : le programme tourne déjà, il faut l'arrêter
            in_time = time.monotonic() - t0 < 2.5
            threading.Thread(target=self._block, args=(pid, res, in_time), daemon=True).start()
        return block

    # ------------------------------------------------------------------ cycle de vie
    def start(self):
        if self.running or psutil is None:
            return
        self.stop_evt = threading.Event()
        from .kernel import KernelClient
        self.kernel = KernelClient(self._kernel_decide, lambda m: self.emit("log", m))
        if self.kernel.connect():
            self.emit("log", "Pilote noyau Malryx connecté : blocage AVANT l'exécution actif")
            self.kernel.start()
        else:
            self.kernel = None
            threading.Thread(target=self._loop, args=(self.stop_evt,), daemon=True, name="execguard").start()
            self.emit("log", "Protection à l'exécution active (surveillance des processus)")
        self.running = True

    def stop(self):
        self.stop_evt.set()
        if self.kernel:
            self.kernel.stop()
            self.kernel = None
        for pid in list(self.held):         # Malryx se ferme : aucun programme ne doit rester figé
            self._release(pid)
        self.running = False

    @property
    def mode(self):
        if not self.running:
            return "arrêtée"
        return "pilote noyau (avant exécution)" if self.kernel else "surveillance des processus"
