"""Page Outils : audit de sécurité, processus, journal."""
import os
from pathlib import Path

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit, QTabWidget, QVBoxLayout, QWidget

from .. import audit, history, treat, winsys
from ..engine import MALWARE, SUSPECT
from ..paths import data_dir
from .common import Page, btn, choose, confirm, info, offer_admin
from .theme import C, icon
from .widgets import Card, Table, label
from .workers import FuncWorker, TaskWorker, busy


class Gauge(QWidget):
    def __init__(self):
        super().__init__()
        self.value = None
        self.setFixedSize(150, 150)

    def set(self, v):
        self.value = v
        self.update()

    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(12, 12, 126, 126)
        p.setPen(QPen(QColor(C["border"]), 12, Qt.SolidLine, Qt.RoundCap))
        p.drawArc(r, 225 * 16, -270 * 16)
        if self.value is not None:
            col = C["ok"] if self.value >= 80 else C["warn"] if self.value >= 50 else C["bad"]
            p.setPen(QPen(QColor(col), 12, Qt.SolidLine, Qt.RoundCap))
            p.drawArc(r, 225 * 16, int(-270 * 16 * self.value / 100))
        p.setPen(QColor(C["text"]))
        f = p.font(); f.setPointSize(22); f.setBold(True); p.setFont(f)
        p.drawText(r, Qt.AlignCenter, "—" if self.value is None else f"{self.value}")


class ToolsPage(Page):
    def __init__(self, app):
        super().__init__(app, "Outils", "Audit de sécurité, processus et journal")
        self.verdicts = {}          # programme -> résultat d'analyse, gardé quand la liste est actualisée
        self.tabs = QTabWidget()
        self.tabs.addTab(self._audit(), "Audit de sécurité")
        self.tabs.addTab(self._procs(), "Processus")
        self.tabs.addTab(self._journal(), "Journal")
        self.tabs.currentChanged.connect(self._tab)
        self.body.addWidget(self.tabs, 1)

    def _box(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 12, 0, 0); v.setSpacing(12)
        return w, v

    def _tab(self, i):
        if i == 1 and not self.p_table.rowCount():
            self._load_procs()
        elif i == 2:
            self._load_journal()

    # ---------- audit ----------
    def _audit(self):
        w, v = self._box()
        top = Card(); h = QHBoxLayout(); top.lay.addLayout(h)
        self.gauge = Gauge(); h.addWidget(self.gauge)
        tv = QVBoxLayout()
        tv.addWidget(label("Score de sécurité", "Section"))
        self.a_sum = label("Vérifie Windows Defender, le pare-feu, l'UAC, SMBv1, le Bureau à distance, les mises à jour, "
                           "BitLocker, le fichier hosts et les détournements du registre.", muted=True, wrap=True)
        tv.addWidget(self.a_sum)
        self.a_btn = btn("  Lancer l'audit", "shield-check", "Primary", slot=self.run_audit)
        tv.addWidget(self.a_btn, 0, Qt.AlignLeft); tv.addStretch()
        h.addLayout(tv, 1)
        v.addWidget(top)
        self.a_table = Table(["", "Point de contrôle", "État", ""], stretch_col=2, hint="Cliquez sur « Lancer l'audit » pour vérifier les réglages de Windows.")
        self.a_table.setColumnWidth(0, 34)
        v.addWidget(self.a_table, 1)
        return w

    def run_audit(self):
        if busy(getattr(self, "_aw", None), self.run_audit):
            return
        self.a_btn.setEnabled(False); self.a_btn.setText("  Audit en cours…"); self.a_table.hint.setText("Audit en cours…")
        self._aw = FuncWorker(audit.run, self.app.settings, self.app.clamav)
        self._aw.result.connect(self._audit_done)
        self._aw.start()

    def _audit_done(self, checks):
        self.a_btn.setEnabled(True); self.a_btn.setText("  Relancer l'audit")
        self.a_table.hint.setText("")
        if isinstance(checks, Exception):
            info(self, "Audit", str(checks)); return
        sc = audit.score(checks)
        self.app.audit_score = sc
        self.gauge.set(sc)
        bad = sum(c["status"] != "ok" for c in checks)
        self.a_sum.setText(f"{len(checks)} points vérifiés · {bad} à améliorer" if bad else f"{len(checks)} points vérifiés · tout est en ordre")
        self.a_table.setRowCount(0)
        col = {"ok": C["ok"], "warn": C["warn"], "bad": C["bad"]}
        for c in sorted(checks, key=lambda c: {"bad": 0, "warn": 1, "ok": 2}[c["status"]]):
            r = self.a_table.add_row(["", c["name"], c["detail"], ""], data=c)
            self.a_table.item(r, 0).setIcon(icon("check" if c["status"] == "ok" else "alert", col[c["status"]], 16))
            if c["fix"] and c["status"] != "ok":
                b = btn(c["fix_label"], slot=lambda _=False, f=c["fix"]: self._fix(f))
                b.setObjectName("Small")
                self.a_table.setCellWidget(r, 3, b)
        self.a_table.resizeColumnToContents(3)
        self.app.refresh_all()

    def _fix(self, f):
        if f == "malryx:realtime":
            self.app.set_realtime(True)
        elif f == "malryx:update":
            self.app.update_signatures()
        elif f == "malryx:scan":
            self.app.start_scan("rapide")
        elif f == "malryx:admin":
            self.app.relaunch_admin()
        else:
            try:
                if f.startswith("ms-settings:") or f.endswith(":"):
                    winsys.open_uri(f)
                else:
                    import subprocess
                    subprocess.Popen(f, shell=True)
            except OSError as e:
                info(self, "Correction", str(e))

    # ---------- processus ----------
    def _procs(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.p_info = label("", muted=True); v.addWidget(self.p_info); top.addStretch()
        self.p_scan = btn("Analyser tout", "search", slot=self._scan_procs)
        self.p_kill = btn("Arrêter le processus", "stop", "Danger", slot=self._kill)
        for b in (btn("Actualiser", "refresh", slot=self._load_procs), self.p_scan,
                  btn("Ouvrir l'emplacement", "folder", slot=self._proc_loc), self.p_kill):
            top.addWidget(b)
        v.addLayout(top)
        self.p_table = Table(["Processus", "PID", "Utilisateur", "Mémoire", "Chemin", "Verdict"], stretch_col=4, hint="Lecture des processus…")
        v.addWidget(self.p_table, 1)
        return w

    def _load_procs(self):
        if busy(getattr(self, "_plw", None), self._load_procs):
            return
        self._plw = FuncWorker(winsys.process_list); self._plw.result.connect(self._procs_loaded); self._plw.start()

    def _procs_loaded(self, procs):
        self.p_table.hint.setText("")
        if isinstance(procs, Exception):
            self.p_info.setText(str(procs)); return
        self.p_table.refill([([p["name"], p["pid"], p["user"], f"{p['mem']:.0f} Mo", p["exe"], ""], p) for p in procs],
                            key=lambda p: (p["pid"], p["born"]))
        self._show_verdicts()
        self.p_info.setText(f"{len(procs)} processus en cours")

    def _show_verdicts(self):
        for r, p in self.p_table.all_data():
            if p["exe"] in self.verdicts:
                self.p_table.set_verdict(r, 5, self.verdicts[p["exe"]])

    def _scan_procs(self):
        exes = list(dict.fromkeys(p["exe"] for _, p in self.p_table.all_data() if p["exe"]))
        if not exes:
            return
        self.p_scan.setEnabled(False)

        def work(progress):
            out = {}
            for i, exe in enumerate(exes):
                progress(f"Analyse des programmes en cours… {i + 1}/{len(exes)}")
                if Path(exe).exists():
                    out[exe] = self.app.engine.scan_file(exe)
            return out
        self._pw = TaskWorker(work); self._pw.progress.connect(self.p_info.setText)
        self._pw.result.connect(self._procs_scanned); self._pw.start()

    def _procs_scanned(self, res):
        self.p_scan.setEnabled(True)
        if isinstance(res, Exception):
            self.p_info.setText(str(res)); return
        self.verdicts.update(res)
        self._show_verdicts()
        bad = [r for r in res.values() if r["verdict"] == MALWARE]
        self.app.threats.add(bad)
        self.p_info.setText(f"Analyse terminée : {len(res)} programme(s), {len(bad)} malveillant(s), "
                            f"{sum(r['verdict'] == SUSPECT for r in res.values())} à vérifier")
        if bad and choose(self, "Processus", f"{len(bad)} programme(s) malveillant(s) en cours d'exécution.", ["Voir et traiter"], True) == 0:
            self.app.show_threats()

    def _proc_loc(self):
        sel = [p for _, p in self.p_table.selected_data()]
        if not sel:
            info(self, "Processus", "Cliquez d'abord sur un processus de la liste.")
        elif sel[0]["exe"]:
            winsys.open_location(sel[0]["exe"])
        else:
            info(self, "Processus", "Windows ne donne pas l'emplacement de ce processus.")

    def _kill(self):
        sel = [p for _, p in self.p_table.selected_data()]
        vital = [p for p in sel if winsys.is_vital(p)]
        sel = [p for p in sel if not winsys.is_vital(p)]
        if vital:
            info(self, "Arrêter", "Windows a besoin de ces processus pour fonctionner, Malryx ne les arrête pas : " +
                 ", ".join(dict.fromkeys(p["name"] for p in vital)) + ".")
        elif not sel:
            info(self, "Arrêter", "Cliquez d'abord sur un processus de la liste (Ctrl + clic pour plusieurs).")
        if not sel:
            return
        names = "\n".join(f"• {p['name']}" for p in sel[:10]) + (f"\n… et {len(sel) - 10} autre(s)" if len(sel) > 10 else "")
        if not confirm(self, "Arrêter", f"Arrêter ces processus ?\n\n{names}\n\nLes données non enregistrées seront perdues.", "Arrêter", True):
            return
        self.p_kill.setEnabled(False)
        self._kw = FuncWorker(lambda: [(p, winsys.kill_pid(p["pid"], p["born"])) for p in sel])
        self._kw.result.connect(self._killed); self._kw.start()

    def _killed(self, res):
        self.p_kill.setEnabled(True)
        self._load_procs()
        if isinstance(res, Exception):
            info(self, "Arrêter", str(res)); return
        for p, ok in res:
            if ok:
                self.app.log(f"Processus arrêté : {p['name']} ({p['pid']})")
        bad = {p["exe"]: self.verdicts[p["exe"]] for p, _ in res if self.verdicts.get(p["exe"], {}).get("verdict") == MALWARE}
        denied = [p["name"] for p, ok in res if not ok and p["exe"] not in bad]
        if denied:
            offer_admin(self, "Arrêter", "Windows a refusé l'arrêt de : " + ", ".join(denied[:8]) + ".")
        if bad and confirm(self, "Quarantaine", "Mettre en quarantaine ?\n" + "\n".join(bad), "Mettre en quarantaine"):
            self._qw = TaskWorker(treat.neutralize, list(bad.values()))
            self._qw.result.connect(self._treated); self._qw.start()

    def _treated(self, res):
        if isinstance(res, Exception):
            info(self, "Quarantaine", str(res)); return
        done = [r for r, action, _ in res if action]
        for r in done:
            history.add("Processus", r, "arrêté + quarantaine")
        self.app.close_threats(done, treated=True)
        info(self, "Quarantaine", treat.summary(res))
        self._load_procs()

    # ---------- journal ----------
    def _journal(self):
        w, v = self._box()
        top = QHBoxLayout(); top.addStretch()
        top.addWidget(btn("Ouvrir le dossier de Malryx", "folder", slot=lambda: winsys.open_folder(data_dir())))
        top.addWidget(btn("Actualiser", "refresh", slot=self._load_journal))
        v.addLayout(top)
        self.j_text = QPlainTextEdit(); self.j_text.setReadOnly(True)
        v.addWidget(self.j_text, 1)
        return w

    def _load_journal(self):
        try:
            with open(data_dir("malryx.log"), "rb") as f:       # la fin seulement : le journal peut faire plusieurs mégaoctets
                f.seek(max(0, os.fstat(f.fileno()).st_size - 300_000))
                text = f.read().decode("utf-8", errors="ignore")
        except OSError:
            text = ""
        self.j_text.setPlainText("\n".join(text.splitlines()[-1500:]) or "Le journal est vide.")
        self.j_text.verticalScrollBar().setValue(self.j_text.verticalScrollBar().maximum())

    def on_show(self):
        self._tab(self.tabs.currentIndex())
