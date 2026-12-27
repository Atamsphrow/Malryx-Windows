"""« Analyser mon PC » : analyse globale façon AVG, problèmes réels par catégorie, « Tout corriger »."""
from PySide6.QtCore import QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QHBoxLayout, QTableWidgetItem, QVBoxLayout, QWidget

from .. import pcscan, winsys
from ..paths import data_dir
from .common import Page, btn, fmt_date, info
from .theme import C, icon
from .widgets import Card, SelectAll, Table, icon_label, label
from .workers import PcScanWorker, TaskWorker

CAT_ICON = {"Sécurité": ("shield", C["bad"]), "Performances": ("zap", C["warn"]),
            "Espace disque": ("disk", C["info"]), "Confidentialité": ("eye", C["accent"])}
# problème → (page, onglet) où l'utilisateur peut agir
WHERE = {"audit": ("tools", 0), "startup": ("performance", 0), "sleep": ("performance", 1), "health": ("performance", 3),
         "cleanup": ("cleanup", 0), "signatures": ("settings", None)}


def short(t, n=36):
    return t if len(t) <= n else t[:n - 1].rstrip() + "…"


class Ring(QWidget):
    def __init__(self, size=150):
        super().__init__()
        self.setFixedSize(size, size)
        self.value, self.text, self.sub, self.color, self.spin = 0.0, "", "", C["accent"], 0
        self.t = QTimer(self); self.t.timeout.connect(self._step)

    def _step(self):
        self.spin = (self.spin + 12) % 360; self.update()

    def set(self, value, text, sub="", color=C["accent"], busy=False):
        self.value, self.text, self.sub, self.color = value, text, sub, color
        self.t.start(33) if busy else self.t.stop()
        self.update()

    def paintEvent(self, _):
        p = QPainter(self); p.setRenderHint(QPainter.Antialiasing)
        w = self.width(); r = QRectF(14, 14, w - 28, w - 28)
        p.setPen(QPen(QColor(C["border"]), 14)); p.drawEllipse(r)
        p.setPen(QPen(QColor(self.color), 14, Qt.SolidLine, Qt.RoundCap))
        if self.t.isActive():
            p.drawArc(r, -self.spin * 16, 90 * 16)
        else:
            p.drawArc(r, 90 * 16, int(-360 * 16 * self.value))
        p.setPen(QColor(C["text"]))
        f = p.font(); f.setPointSize(26); f.setBold(True); p.setFont(f)
        p.drawText(QRectF(0, w / 2 - 34, w, 44), Qt.AlignCenter, self.text)
        f.setPointSize(9); f.setBold(False); p.setFont(f); p.setPen(QColor(C["muted"]))
        p.drawText(QRectF(10, w / 2 + 10, w - 20, 40), Qt.AlignCenter | Qt.TextWordWrap, self.sub)


class PcScanPage(Page):
    def __init__(self, app):
        super().__init__(app, "Analyse du PC", "Menaces, sécurité, espace, performances et confidentialité en une seule analyse")
        self.problems = []
        self.worker = self._fw = None
        top = Card(); h = QHBoxLayout(); top.lay.addLayout(h)
        self.ring = Ring(); h.addWidget(self.ring); h.addSpacing(20)
        v = QVBoxLayout(); v.addStretch()
        self.title = label("Votre PC n'a pas encore été analysé", "HeroTitle")
        self.sub = label("Malryx vérifie les menaces, la sécurité de Windows, les fichiers inutiles, les traces de navigation, "
                         "la télémétrie, les logiciels obsolètes, le démarrage et la santé du système. Seuls de vrais problèmes sont comptés.",
                         muted=True, wrap=True)
        v.addWidget(self.title); v.addWidget(self.sub); v.addSpacing(8)
        bl = QHBoxLayout()
        self.go_btn = btn("  Analyser mon PC", "search", "Primary", slot=self.start)
        self.go_btn.setMinimumHeight(46); self.go_btn.setMinimumWidth(200)
        self.fix_btn = btn("  Tout corriger", "check", "Primary", slot=self.fix_all)
        self.fix_btn.setMinimumHeight(46); self.fix_btn.hide()
        self.stop_btn = btn("Arrêter", "stop", "Danger", slot=self._stop); self.stop_btn.hide()
        bl.addWidget(self.go_btn); bl.addWidget(self.fix_btn); bl.addWidget(self.stop_btn); bl.addStretch()
        v.addLayout(bl); v.addStretch()
        h.addLayout(v, 1)
        self.body.addWidget(top)

        grid = QHBoxLayout(); grid.setSpacing(16)
        self.cards = {}
        for cat in pcscan.CATEGORIES:
            c = Card(pad=16, spacing=4)
            hh = QHBoxLayout(); ic, col = CAT_ICON[cat]
            hh.addWidget(icon_label(ic, col, 22)); hh.addWidget(label(cat, "Section")); hh.addStretch()
            c.lay.addLayout(hh)
            n = label("—", "StatValue"); c.lay.addWidget(n)
            d = label("", muted=True); c.lay.addWidget(d)
            self.cards[cat] = (n, d)
            grid.addWidget(c, 1)
        self.body.addLayout(grid)

        res = Card()
        hh = QHBoxLayout(); hh.addWidget(label("Problèmes détectés", "Section")); hh.addStretch()
        self.res_info = label("", muted=True); hh.addWidget(self.res_info)
        res.lay.addLayout(hh)
        self.table = Table(["", "Catégorie", "Problème", "Détail", "Action"], stretch_col=3,
                           hint="Cliquez sur « Analyser mon PC » : les problèmes trouvés s'afficheront ici.")
        self.table.setColumnWidth(0, 34)
        hh.addWidget(SelectAll(self.table))
        res.lay.addWidget(self.table)
        self.body.addWidget(res, 1)
        self._show_last()

    def _show_last(self):
        ps = self.app.settings["pcscan"]
        if ps.get("last"):
            self.title.setText("Analysez votre PC de temps en temps")
            self.sub.setText(f"Dernière analyse : {fmt_date(ps['last'])} · {ps['problems']} problème(s). Relancez pour un état à jour.")
        self.ring.set(0, "?", "non analysé", C["muted"])

    # ---------- analyse ----------
    def start(self):
        self.app.go("pcscan")
        if self.stop_btn.isVisibleTo(self) or self._fw and self._fw.isRunning():       # analyse ou corrections en cours
            return
        self.table.setRowCount(0); self.res_info.setText(""); self.table.hint.setText("Analyse en cours…")
        self.go_btn.hide(); self.fix_btn.hide(); self.stop_btn.show()
        self.title.setText("Analyse en cours…")
        for n, d in self.cards.values():
            n.setText("…"); d.setText("")
        self.ring.set(0, "", "", C["accent"], busy=True)
        w = self.worker = PcScanWorker(self.app)

        def step(s, i, n):
            if self.worker is w:
                self.sub.setText(f"Étape {min(i + 1, n)}/{n} : {s}")
                self.ring.set(i / n, f"{int(100 * i / n)} %", s, C["accent"], busy=i < n)
        w.step.connect(step)
        w.done.connect(lambda r: self._done(r) if self.worker is w else None)
        w.start()

    def _stop(self):
        """Réponse immédiate : l'étape en cours (PowerShell, winget…) peut mettre une minute à se terminer, sans gêner."""
        w, self.worker = self.worker, None
        if w:
            w.cancel()
        self._done(None)

    def _failed(self, title, text):
        self.title.setText(title); self.sub.setText(text); self.table.hint.setText("")
        self.ring.set(0, "?", "non analysé", C["muted"])
        for n, d in self.cards.values():
            n.setText("—"); n.setStyleSheet(""); d.setText("")

    def _done(self, problems):
        self.stop_btn.hide(); self.go_btn.show(); self.go_btn.setText("  Analyser à nouveau")
        if problems is None:
            self._failed("Analyse arrêtée", "Relancez-la quand vous voulez : rien n'a été modifié."); return
        if isinstance(problems, Exception):
            self._failed("L'analyse a échoué", str(problems)); return
        self.app.threats.add([t for p in problems if p["fix"] == "threats" for t in p["data"]])
        self.problems = problems
        self.table.hint.setText("Aucun problème : rien à corriger.")
        n = len(problems)
        bad = sum(p["severity"] == "bad" for p in problems)
        col = C["ok"] if n == 0 else C["bad"] if bad else C["warn"]
        self.ring.set(1, str(n), "problème(s)" if n else "tout va bien", col)
        if n == 0:
            self.title.setText("Aucun problème détecté")
            self.sub.setText("Votre PC est sain, rapide et protégé.")
        else:
            autos = sum(p["auto"] for p in problems)
            self.title.setText(f"{n} problème(s) à résoudre")
            self.sub.setText(f"{bad} important(s). {autos} peuvent être corrigés automatiquement avec « Tout corriger », "
                             "les autres demandent votre choix (bouton « Voir »).")
            self.fix_btn.setVisible(autos > 0)
        for cat, (num, d) in self.cards.items():
            items = [p for p in problems if p["category"] == cat]
            num.setText(str(len(items)))
            num.setStyleSheet(f"color:{C['ok'] if not items else C['bad'] if any(p['severity'] == 'bad' for p in items) else C['warn']}")
            d.setText("Rien à signaler" if not items else short(items[0]["title"]))
        self.table.setRowCount(0)
        for p in problems:
            r = self.table.add_row(["", p["category"], p["title"], p["detail"], ""], data=p)
            it = self.table.item(r, 0)
            it.setIcon(icon("alert", C["bad"] if p["severity"] == "bad" else C["warn"], 16))
            if p["auto"]:
                it.setFlags(it.flags() | Qt.ItemIsUserCheckable); it.setCheckState(Qt.Checked)
            b = btn("Corriger" if p["auto"] else "Voir", slot=lambda _=False, row=r: self._action(row))
            b.setObjectName("Small")
            self.table.setCellWidget(r, 4, b)
        self.table.setColumnWidth(4, 130)
        self.res_info.setText(f"{len(problems)} problème(s)")
        self.app.refresh_all()

    # ---------- corrections ----------
    def _action(self, row):
        p = self.table.item(row, 0).data(Qt.UserRole)
        if p["auto"]:
            self._run_fixes([(row, p)])
        elif p["fix"] == "review_threats":
            self.app.pages["scan"].show_results("Éléments suspects", p["data"])
        elif p["fix"] == "logs":
            winsys.open_folder(data_dir("journaux"))
        else:
            page, tab = WHERE[p["fix"]]
            if tab is not None:
                self.app.pages[page].tabs.setCurrentIndex(tab)
            self.app.go(page)

    def fix_all(self):
        rows = [(r, d) for r, d in self.table.all_data()        # uniquement les lignes cochées
                if self.table.item(r, 0).flags() & Qt.ItemIsUserCheckable and self.table.item(r, 0).checkState() == Qt.Checked]
        if rows:
            self._run_fixes(rows)
        else:
            info(self, "Correction", "Cochez au moins un problème à corriger.")

    def _busy(self, on):
        for w in (self.fix_btn, self.go_btn, self.table):
            w.setEnabled(not on)

    def _run_fixes(self, rows):
        self._busy(True)

        def work(progress):
            out = []
            for r, p in rows:
                progress(f"Correction : {p['title']}…")
                if p["fix"] == "realtime":
                    out.append((r, "protection réactivée")); continue
                try:
                    out.append((r, pcscan.fix(self.app, p, progress) or "corrigé"))
                except Exception as e:
                    out.append((r, f"échec : {e}"))
            return out
        self._fw = TaskWorker(work)
        self._fw.progress.connect(lambda m: self.sub.setText(m))
        self._fw.result.connect(self._fixed)
        self._fw.start()

    def _fixed(self, res):
        self._busy(False)
        if isinstance(res, Exception):
            info(self, "Correction", str(res)); return
        for r, msg in res:
            it = self.table.item(r, 0)
            ok = not msg.startswith("échec")
            if not ok:              # on garde la case et le bouton pour pouvoir réessayer ; la raison est affichée
                it.setIcon(icon("alert", C["bad"], 16))
                d = self.table.item(r, 3); d.setText(msg.capitalize()); d.setToolTip(msg); d.setForeground(QColor(C["bad"]))
                continue
            it.setFlags(it.flags() & ~Qt.ItemIsUserCheckable); it.setData(Qt.CheckStateRole, None)
            it.setIcon(icon("check", C["ok"], 16))
            self.table.removeCellWidget(r, 4)
            cell = QTableWidgetItem(msg); cell.setForeground(QColor(C["ok"])); cell.setToolTip(msg)
            self.table.setItem(r, 4, cell)
            p = self.table.item(r, 0).data(Qt.UserRole)
            if p and p["fix"] == "realtime":
                self.app.set_realtime(True)
        self.table.resizeColumnToContents(4)
        remaining = [d for r, d in self.table.all_data() if self.table.cellWidget(r, 4)]
        left = len(remaining)
        for cat, (num, d) in self.cards.items():
            items = [p for p in remaining if p["category"] == cat]
            num.setText(str(len(items)))
            num.setStyleSheet(f"color:{C['ok'] if not items else C['warn']}")
            d.setText("Rien à signaler" if not items else short(items[0]["title"]))
        self.fix_btn.setVisible(any(p["auto"] for p in remaining))
        self.title.setText("Corrections appliquées" + (f" · {left} problème(s) demandent votre choix" if left else ""))
        self.sub.setText("Relancez l'analyse pour vérifier le résultat.")
        self.ring.set(1, str(left), "restant(s)", C["ok"] if not left else C["warn"])
        self.app.settings["pcscan"] = {**self.app.settings["pcscan"], "problems": left}
        self.app.refresh_all()
