"""Historique des détections, rapports d'analyse et menaces encore à traiter."""
import json
import os
import threading
from datetime import datetime

from .engine import MALWARE
from .paths import data_dir
from .settings import norm
from .treat import gone

HIST = data_dir("historique.jsonl")
REPORTS = data_dir("rapports")
KEEP = 200              # rapports gardés


def add(source, result, action):
    entry = {"date": datetime.now().isoformat(timespec="seconds"), "source": source,
             "threat": result.get("threat") or result.get("verdict"), "verdict": result.get("verdict"),
             "path": result.get("package") or result.get("path"), "sha256": result.get("sha256"),
             "action": action, "reasons": (result.get("reasons") or [])[:6]}
    try:
        with open(HIST, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:                 # disque plein, fichier ouvert ailleurs : la protection, elle, continue
        pass
    return entry


def entries(limit=2000):
    """Les plus récentes d'abord ; limit=None : toutes."""
    try:
        lines = HIST.read_text(encoding="utf-8", errors="ignore").split("\n")
    except OSError:
        return []
    out = []
    for line in lines[-limit - 1:] if limit else lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("date"):
            out.append({"source": "", "threat": "", "verdict": "", "path": "", "sha256": None, "action": "", "reasons": [], **e})
    return out[::-1]


def clear():
    HIST.write_text("", encoding="utf-8")


def save_report(summary, results, stages=None):
    rep = {"date": datetime.now().isoformat(timespec="seconds"), "summary": summary, "stages": stages or [],
           "detections": results}
    p = REPORTS / f"analyse_{datetime.now():%Y%m%d_%H%M%S}.json"
    p.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8", errors="replace")
    for old in _report_files()[KEEP:]:
        try:
            old.unlink()
        except OSError:
            pass
    return p


def _report_files():
    return sorted(REPORTS.glob("analyse_*.json"), reverse=True)


def reports():
    out = []
    for p in _report_files()[:KEEP]:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        if isinstance(d, dict) and d.get("date") and isinstance(d.get("summary"), dict):
            d["file"] = str(p)
            out.append(d)
    return out


class OpenThreats:
    """Menaces détectées et pas encore traitées. Gardées sur le disque : fermer Malryx ne les fait pas oublier."""

    def __init__(self, settings):
        self.settings, self.path, self.lock = settings, data_dir("menaces.json"), threading.Lock()
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            self.items = {norm(r["path"]): {"verdict": MALWARE, "threat": None, "reasons": [], "sha256": None, "score": 100, **r}
                          for r in saved if isinstance(r, dict) and r.get("path") and isinstance(r["path"], str)}
        except (OSError, ValueError, TypeError):
            self.items = {}
        self.refresh()

    def __len__(self):
        return len(self.items)

    def list(self):
        return list(self.items.values())

    def _change(self, items):
        if items != self.items:
            self.items = items
            try:
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(list(items.values())), encoding="utf-8")
                os.replace(tmp, self.path)
            except OSError:
                pass

    def add(self, results):
        with self.lock:
            self._change({**self.items, **{norm(r["path"]): r for r in results if r["verdict"] == MALWARE and r.get("path")}})

    def close(self, results, treated=False):
        """Menaces neutralisées (treated) ou autorisées par l'utilisateur. Peut être appelé depuis n'importe quel fil."""
        over = {norm(r["path"]) for r in results if r.get("path")}
        with self.lock:
            self._change({k: r for k, r in self.items.items() if k not in over})
        if treated and results:
            self.settings.bump("threats", len(results))

    def scanned(self, seen, results, registry):
        """Fin d'une analyse. seen : fichiers relus ; registry : le registre a été vérifié. Ce qui n'est plus malveillant
        (fausse alerte corrigée par de nouvelles signatures, registre réparé) est oublié."""
        with self.lock:
            left = {k: r for k, r in self.items.items() if not (registry if r.get("registry") else k in seen)}
            self._change({**left, **{norm(r["path"]): r for r in results if r["verdict"] == MALWARE}})

    def refresh(self):
        """Oublie les fichiers supprimés entre-temps et ceux que l'utilisateur a autorisés."""
        with self.lock:
            self._change({k: r for k, r in self.items.items()
                          if not self.settings.is_excluded(r["path"]) and (r.get("registry") or not gone(r["path"]))})
