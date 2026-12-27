"""Page Analyse : choix du type, progression par étapes, résultats et traitement des menaces."""
import time
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QListWidgetItem, QFileDialog, QHBoxLayout, QListWidget, QProgressBar, QPushButton, QSizePolicy,
                               QStackedWidget, QVBoxLayout, QWidget)

from .. import history, treat, winsys
from ..engine import MALWARE, SUSPECT
from .common import DetailDialog, Page, btn, confirm, info
from .theme import C, icon, pixmap
from .widgets import Card, Hint, SelectAll, Table, icon_label, label
from .workers import STAGES, ScanWorker, TaskWorker


TITLES = {"rapide": "Analyse rapide", "complète": "Analyse complète", "personnalisée": "Analyse personnalisée"}


def duration(seconds):
    sec = int(seconds)
    return f"{sec // 3600} h {sec // 60 % 60:02d} min" if sec >= 3600 else f"{sec // 60} min {sec % 60:02d} s" if sec >= 60 else f"{sec} s"


def sum_up(s):
    """« 12 345 éléments analysés en 40 s · 11 000 déjà vérifiés et inchangés · 3 illisibles »"""
    text = f"{s['count']:,} éléments analysés en {duration(s['seconds'])}"
    if s.get("known"):
        text += f" · {s['known']:,} déjà vérifiés et inchangés"
    if s.get("unread"):
        text += f" · {s['unread']:,} illisibles (utilisés ou protégés par Windows)"
    return text.replace(",", " ")


class ScanTypeCard(QPushButton):
    def __init__(self, ic, title, desc, badge=None):
        super().__init__()
        self.setObjectName("Big")
        self.setCursor(Qt.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Minimum)      # les trois cartes ont la même hauteur
        v = QVBoxLayout(self); v.setContentsMargins(20, 18, 20, 18)
        h = QHBoxLayout(); h.addWidget(icon_label(ic, C["accent"], 30)); h.addStretch()
        if badge:
            b = label(badge, "Chip"); b.setStyleSheet(f"color:{C['ok']}"); h.addWidget(b)
        v.addLayout(h)
        t = label(title, "Section"); t.setAttribute(Qt.WA_TransparentForMouseEvents)
        d = label(desc, muted=True, wrap=True); d.setAttribute(Qt.WA_TransparentForMouseEvents)
        v.addWidget(t); v.addWidget(d); v.addStretch()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.setMinimumHeight(max(170, self.layout().heightForWidth(self.width())))     # un bouton ne tient pas compte de son texte


class StageRow(QWidget):
    def __init__(self, name):
        super().__init__()
        h = QHBoxLayout(self); h.setContentsMargins(4, 6, 4, 6)
        self.ic = label(); self.ic.setFixedSize(22, 22)
        self.name = label(name)
        h.addWidget(self.ic); h.addWidget(self.name, 1)
        self.set("pending")

    def set(self, state):
        if state == "done":
            self.ic.setPixmap(pixmap("check", C["ok"], 18)); self.name.setStyleSheet(f"color:{C['text']}")
        elif state == "running":
            self.ic.setPixmap(pixmap("refresh", C["accent"], 18)); self.name.setStyleSheet("font-weight:700")
        else:
            self.ic.setPixmap(pixmap("minus", C["border"], 18)); self.name.setStyleSheet(f"color:{C['muted']}")


class ScanPage(Page):
    def __init__(self, app):
        super().__init__(app, "Analyse", "Recherchez les malwares, ransomwares, logiciels espions et programmes indésirables")
        self.worker = None
        self.treating = False           # mise en quarantaine en cours
        self.custom_paths = []
        self.stack = QStackedWidget()
        self.body.addWidget(self.stack)
        self.stack.addWidget(self._build_choice())
        self.stack.addWidget(self._build_run())
        self.setAcceptDrops(True)

    # ---------- écran de choix ----------
    def _build_choice(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(16)
        row = QHBoxLayout(); row.setSpacing(16)
        a = ScanTypeCard("zap", TITLES["rapide"],
                         "Mémoire, éléments de démarrage, registre et dossiers où se cachent la plupart des malwares. "
                         "Les fichiers déjà vérifiés et inchangés ne sont pas relus.", "Recommandée")
        a.clicked.connect(lambda: self.start("rapide"))
        b = ScanTypeCard("disk", TITLES["complète"],
                         "Tout ce qui précède, plus chaque fichier de tous les disques. Peut prendre plus d'une heure.")
        b.clicked.connect(lambda: self.start("complète"))
        c = ScanTypeCard("folder", TITLES["personnalisée"],
                         "Choisissez les dossiers, fichiers ou clés USB à analyser. Vous pouvez aussi les glisser-déposer ici.")
        c.clicked.connect(self._custom_focus)
        for x in (a, b, c):
            row.addWidget(x, 1)
        v.addLayout(row)

        cc = Card()
        h = QHBoxLayout(); h.addWidget(label("Éléments à analyser", "Section")); h.addStretch()
        h.addWidget(btn("Ajouter un dossier", "plus", slot=self._add_dir))
        h.addWidget(btn("Ajouter des fichiers", "plus", slot=self._add_files))
        h.addWidget(btn("Retirer", "minus", slot=self._remove))
        cc.lay.addLayout(h)
        self.custom_list = QListWidget(); self.custom_list.setMinimumHeight(120)
        Hint(self.custom_list, "Ajoutez les fichiers ou les dossiers à analyser.")
        cc.lay.addWidget(self.custom_list)
        h2 = QHBoxLayout()
        h2.addWidget(label("Astuce : glissez des fichiers sur cette fenêtre, ou faites un clic droit → « Analyser avec Malryx » dans l'Explorateur.", muted=True, wrap=True), 1)
        self.custom_go = btn("  Lancer l'analyse personnalisée", "play", "Primary", slot=lambda: self.start("personnalisée", self.custom_paths))
        h2.addWidget(self.custom_go)
        cc.lay.addLayout(h2)
        v.addWidget(cc, 1)
        return w

    def _custom_focus(self):
        if self.custom_paths:
            self.start("personnalisée", self.custom_paths)
        else:
            self._add_dir()

    def _add_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Dossier à analyser")
        if d:
            self.add_paths([d])

    def _add_files(self):
        fs, _ = QFileDialog.getOpenFileNames(self, "Fichiers à analyser")
        self.add_paths(fs)

    def add_paths(self, paths):
        for p in paths:
            if p and p not in self.custom_paths:
                self.custom_paths.append(p)
                self.custom_list.addItem(QListWidgetItem(icon("folder" if Path(p).is_dir() else "list", C["muted"], 16), p))

    def _remove(self):
        for it in self.custom_list.selectedItems():
            self.custom_paths.remove(it.text())
            self.custom_list.takeItem(self.custom_list.row(it))

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        paths = [u.toLocalFile() for u in e.mimeData().urls() if u.toLocalFile()]
        if paths:
            self.start("personnalisée", paths)

    # ---------- écran d'analyse ----------
    def _build_run(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(16)
        top = QHBoxLayout(); top.setSpacing(16)
        self.stage_card = Card(); self.stage_card.setFixedWidth(300)
        self.stage_title = label("", "Section")
        self.stage_card.lay.addWidget(self.stage_title)
        self.stage_box = QVBoxLayout(); self.stage_box.setSpacing(0)
        self.stage_card.lay.addLayout(self.stage_box)
        self.stage_card.lay.addStretch()
        top.addWidget(self.stage_card)

        right = Card()
        self.status = label("", "HeroTitle"); self.status.setStyleSheet("font-size:16pt")
        right.lay.addWidget(self.status)
        nums = QHBoxLayout(); nums.setSpacing(30)
        self.n_items, self.n_bad, self.n_sus, self.n_time = (self._num(nums, t, c) for t, c in (
            ("Éléments analysés", C["text"]), ("Menaces", C["bad"]), ("Suspects", C["warn"]), ("Durée", C["text"])))
        nums.addStretch()
        right.lay.addLayout(nums)
        self.bar = QProgressBar(); self.bar.setFixedHeight(10); self.bar.setTextVisible(False)
        right.lay.addWidget(self.bar)
        self.current = label("", muted=True); self.current.setMinimumWidth(100)
        right.lay.addWidget(self.current)
        self.notes = label("", wrap=True); self.notes.setStyleSheet(f"color:{C['warn']}")
        right.lay.addWidget(self.notes)
        bl = QHBoxLayout(); bl.addStretch()
        self.pause_b = btn("Pause", "pause", slot=self._pause)
        self.cancel_b = btn("Annuler", "stop", "Danger", slot=self._cancel)
        self.new_b = btn("Nouvelle analyse", "refresh", slot=self._choices)
        bl.addWidget(self.pause_b); bl.addWidget(self.cancel_b); bl.addWidget(self.new_b)
        right.lay.addLayout(bl)
        right.lay.addStretch()
        top.addWidget(right, 1)
        v.addLayout(top)

        res = Card()
        h = QHBoxLayout(); self.res_title = label("Détections", "Section"); res.lay.addWidget(self.res_title); h.addStretch()
        self.q_btn = btn("  Mettre en quarantaine", "box", "Primary", slot=self._quarantine_selected)
        self.ign_btn = btn("Ignorer toujours", slot=self._allow_selected)
        self.loc_btn = btn("Ouvrir l'emplacement", "folder", slot=self._open_loc)
        res.lay.addLayout(h)
        self.table = Table(["", "Verdict", "Menace", "Élément", "Raison principale"], stretch_col=3, path_col=3)
        self.sel_all = SelectAll(self.table)
        for b in (self.sel_all, self.loc_btn, self.ign_btn, self.q_btn):
            h.addWidget(b)
        self.table.cellDoubleClicked.connect(self._details)
        res.lay.addWidget(self.table)
        v.addWidget(res, 1)
        self.timer = QTimer(self); self.timer.timeout.connect(self._tick)
        return w

    def _num(self, lay, title, color):
        v = QVBoxLayout(); v.setSpacing(0)
        n = label("0", "StatValue"); n.setStyleSheet(f"color:{color}")
        v.addWidget(n); v.addWidget(label(title, muted=True))
        lay.addLayout(v)
        return n

    def _choices(self):
        self.stack.setCurrentIndex(0)

    # ---------- déroulement ----------
    def running(self):
        return bool(self.worker and self.worker.isRunning())

    def _reset(self, title, stages):
        self.stack.setCurrentIndex(1)
        self.table.setRowCount(0)
        while self.stage_box.count():
            it = self.stage_box.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        self.stage_rows = [StageRow(n) for n in stages]
        for r in self.stage_rows:
            self.stage_box.addWidget(r)
        self.stage_card.setVisible(bool(stages))
        self.stage_title.setText(title)
        self.res_title.setText("Détections")
        for n in (self.n_items, self.n_bad, self.n_sus):
            n.setText("0")
        self.n_time.setText("—")
        self.current.setText(""); self.notes.hide()
        for b in (self.pause_b, self.cancel_b):
            b.setVisible(bool(stages))
        self.new_b.setVisible(not stages)
        self._actions(False)

    def _say(self, text, color=C["text"]):
        self.status.setText(text)
        self.status.setStyleSheet(f"font-size:16pt;color:{color}")

    def show_results(self, title, results):
        """Éléments déjà détectés (menaces en attente, suspects de l'analyse du PC), avec les mêmes boutons de traitement."""
        self.app.go("scan")
        if self.running():
            self.stack.setCurrentIndex(1)
            info(self, title, "Une analyse est en cours : ces éléments seront affichés une fois qu'elle sera terminée.")
            return
        self._reset(title, [])
        bad = sum(r["verdict"] == MALWARE for r in results)
        self._say(title, C["bad"] if bad else C["warn"])
        self.bar.setRange(0, 1); self.bar.setValue(1)
        for r in results:
            self._row(r)
        for n, v in ((self.n_items, len(results)), (self.n_bad, bad), (self.n_sus, len(results) - bad)):
            n.setText(str(v))
        self._actions(bool(results))
        if results:
            self.current.setText("Cochez les éléments à traiter. Double-cliquez sur une ligne pour savoir pourquoi elle est signalée.")

    def start(self, mode, paths=(), show=True):
        """show=False : analyse planifiée, la fenêtre ne vient pas au premier plan."""
        if self.running():
            self.stack.setCurrentIndex(1)
            if show:
                self.app.go("scan")
                info(self, "Analyse en cours", "Une analyse est déjà en cours.")
            return
        if mode == "personnalisée" and not paths:
            self._add_dir()
            return
        if show:
            self.app.go("scan")
        self._reset(TITLES[mode], STAGES[mode])
        self._say("Analyse en cours…")
        self.bar.setRange(0, 0)
        self.pause_b.setText("Pause"); self.pause_b.setIcon(icon("pause")); self.paused = False
        for b in (self.pause_b, self.cancel_b):
            b.setEnabled(True)
        self.t0 = time.time()
        self.timer.start(1000)
        self.worker = ScanWorker(self.app.engine, self.app.settings, mode, paths, self.app.clamav)
        self.worker.progress.connect(self._progress)
        self.worker.stage.connect(lambda i, s: self.stage_rows[i].set(s))
        self.worker.found.connect(self._found)
        self.worker.done.connect(self._done)
        self.worker.start()
        self.app.log(f"Analyse {mode} démarrée")
        self.app.tray_status(f"Analyse {mode} en cours…")

    def _tick(self):
        if not self.paused:
            s = int(time.time() - self.t0)
            self.n_time.setText(f"{s // 3600}:{s // 60 % 60:02d}:{s % 60:02d}" if s >= 3600 else f"{s // 60:02d}:{s % 60:02d}")

    def _progress(self, done, total, cur):
        self.n_items.setText(f"{done:,}".replace(",", " "))
        if total:
            self.bar.setRange(0, total); self.bar.setValue(done)
        else:
            self.bar.setRange(0, 0)
        if cur:
            self.current.setText(self.current.fontMetrics().elidedText(cur, Qt.ElideMiddle, max(300, self.current.width())))

    def _row(self, r):
        row = self.table.add_row(["", r["verdict"], r.get("threat") or "", r["path"], (r.get("reasons") or [""])[0]],
                                 data=r, verdict_col=1)
        it = self.table.item(row, 0)
        it.setFlags(it.flags() | Qt.ItemIsUserCheckable)
        it.setCheckState(Qt.Checked if r["verdict"] == MALWARE else Qt.Unchecked)
        self.res_title.setText(f"Détections ({self.table.rowCount()})")

    def _found(self, r):
        self._row(r)
        self.n_bad.setText(str(self.worker.counts["bad"]))
        self.n_sus.setText(str(self.worker.counts["sus"]))
        history.add("Analyse", r, "détecté")

    def _done(self, s):
        self.timer.stop(); self.paused = False; self._tick()
        self.pause_b.hide(); self.cancel_b.hide(); self.new_b.show()
        if s["malware"]:
            self._say(f"{s['malware']} menace(s) détectée(s)" + (" · analyse arrêtée avant la fin" if s["cancelled"] else ""), C["bad"])
        elif s["cancelled"]:
            self._say("Analyse arrêtée avant la fin", C["muted"])
        elif s["errors"]:
            self._say("Analyse incomplète", C["warn"])
        elif not s["count"]:
            self._say("Aucun fichier analysé", C["warn"])
        elif s["suspect"]:
            self._say(f"Aucune menace · {s['suspect']} élément(s) suspect(s)", C["warn"])
        else:
            self._say("Aucune menace détectée", C["ok"])
        self.current.setText(sum_up(s))
        notes = [f"Étape en panne – {e}" for e in s["errors"]] + s["notes"]
        if not s["count"] and not s["cancelled"]:
            notes.append("Ces éléments sont vides, introuvables ou dans la liste autorisée (Historique → Liste autorisée).")
        self.notes.setText("\n".join(notes)); self.notes.setVisible(bool(notes))
        self.bar.setRange(0, 1); self.bar.setValue(1)
        self._actions(s["malware"] + s["suspect"] > 0)
        try:
            history.save_report(s, self.worker.results, self.worker.stage_names)
        except OSError as e:
            self.app.log(f"Rapport d'analyse non enregistré : {e}")
        if s["cancelled"]:
            self.app.threats.add(self.worker.results)
        else:
            self.app.threats.scanned(self.worker.seen_global - self.worker.unread, self.worker.results,
                                     registry=s["mode"] != "personnalisée" and not s["errors"])
        self.app.after_scan(s)

    def _actions(self, on):
        for b in (self.q_btn, self.ign_btn, self.loc_btn):
            b.setEnabled(on and not self.treating)

    def _pause(self):
        self.paused = not self.paused
        if self.paused:
            self._paused_at = time.time()
        else:
            self.t0 += time.time() - self._paused_at        # la pause ne compte pas dans la durée
        self.worker.pause(self.paused)
        self.pause_b.setText("Reprendre" if self.paused else "Pause")
        self.pause_b.setIcon(icon("play" if self.paused else "pause"))
        self._say("Analyse en pause" if self.paused else "Analyse en cours…")

    def _cancel(self):
        if self.worker:
            self.worker.cancel()
            for b in (self.pause_b, self.cancel_b):
                b.setEnabled(False)
            self._say("Arrêt de l'analyse…")

    def _open(self, row):
        """Ligne pas encore traitée ni autorisée ?"""
        return bool(self.table.item(row, 0).flags() & Qt.ItemIsUserCheckable)

    def to_check(self):
        """Nombre d'éléments suspects affichés ici et qui attendent encore une décision."""
        return sum(self._open(r) and d["verdict"] == SUSPECT for r, d in self.table.all_data())

    def _checked(self):
        return [d for r, d in self.table.all_data() if self._open(r) and self.table.item(r, 0).checkState() == Qt.Checked]

    def _mark(self, results):
        """Éléments réglés : [(élément, texte affiché, couleur)]. Ils sont retrouvés par leur chemin : une analyse planifiée a pu
        vider le tableau pendant la question de Windows, et les numéros de ligne d'avant ne voudraient plus rien dire."""
        rows = {d["path"]: row for row, d in self.table.all_data()}
        for r, text, color in results:
            if r["path"] in rows:
                it, verdict = (self.table.item(rows[r["path"]], c) for c in (0, 1))
                it.setFlags(it.flags() & ~Qt.ItemIsUserCheckable)
                it.setData(Qt.CheckStateRole, None)
                it.setIcon(icon("check", color, 16))
                verdict.setText(text); verdict.setForeground(Qt.gray)
        self._actions(not self.running() and any(map(self._open, range(self.table.rowCount()))))

    def _quarantine_selected(self):
        self._quarantine(self._checked())

    def _quarantine(self, items):
        if not items:
            info(self, "Quarantaine", "Cochez les éléments à mettre en quarantaine.")
            return
        self.treating = True
        self._actions(False); self.new_b.setEnabled(False); self.table.setEnabled(False)
        self._qw = TaskWorker(treat.neutralize, items)
        self._qw.progress.connect(self.current.setText)
        self._qw.result.connect(self._treated)
        self._qw.start()

    def _treated(self, res):
        self.treating = False
        self.new_b.setEnabled(True); self.table.setEnabled(True)
        if isinstance(res, Exception):
            self._mark([])
            info(self, "Quarantaine", str(res)); return
        done = []
        for r, action, why in res:
            if action:
                history.add("Analyse", r, action); done.append(r)
            else:
                self.app.log(f"Quarantaine impossible : {r['path']} ({why})")
        self._mark([(r, "RÉPARÉ" if r.get("registry") else "SUPPRIMÉ" if action == treat.ABSENT else "EN QUARANTAINE", C["ok"])
                    for r, action, _ in res if action])
        self.app.close_threats(done, treated=True)
        if not self.running():
            self.current.setText(f"{len(done)}/{len(res)} élément(s) traité(s)")
        self.app.refresh_all()
        info(self, "Quarantaine", treat.summary(res))

    def _allow_selected(self):
        # d'abord la ligne cliquée : les menaces sont cochées d'office, les autoriser toutes par mégarde serait dangereux
        items = [r for row, r in self.table.selected_data() if self._open(row)] or self._checked()
        if not items:
            info(self, "Liste autorisée", "Cliquez d'abord sur les éléments à autoriser.")
            return
        names = "\n".join("• " + r["path"] for r in items[:6]) + (f"\n… et {len(items) - 6} autre(s)" if len(items) > 6 else "")
        if not confirm(self, "Liste autorisée", f"Ne plus jamais signaler ces {len(items)} élément(s) ?\n{names}\n\n"
                       "N'ajoutez que des fichiers dont vous êtes sûr.", "Autoriser", any(r["verdict"] == MALWARE for r in items)):
            return
        self.app.settings.allow([r["path"] for r in items])
        self.app.close_threats(items)
        self._mark([(r, "AUTORISÉ", C["muted"]) for r in items])
        for r in items:
            history.add("Liste autorisée", r, "autorisé par l'utilisateur")
        self.app.refresh_all()

    def _open_loc(self):
        sel = self.table.selected_data()
        if not sel:
            info(self, "Ouvrir l'emplacement", "Cliquez d'abord sur une ligne du tableau.")
        elif sel[0][1].get("registry"):
            info(self, "Ouvrir l'emplacement", "Cet élément est une valeur du registre de Windows, pas un fichier.")
        elif not Path(sel[0][1]["path"]).exists():
            info(self, "Ouvrir l'emplacement", "Ce fichier n'est plus à cet endroit.")
        else:
            winsys.open_location(sel[0][1]["path"])

    def _details(self, row, _col):
        r = self.table.item(row, 0).data(Qt.UserRole)
        d = DetailDialog(self, r, [("Réparer" if r.get("registry") else "Mettre en quarantaine", "q", "Primary")]
                         if self._open(row) and self.q_btn.isEnabled() else [])
        if d.exec() and d.choice == "q":
            self._quarantine([r])
