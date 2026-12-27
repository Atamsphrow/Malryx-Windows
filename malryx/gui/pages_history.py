"""Page Historique : quarantaine, historique des détections, rapports d'analyse, liste autorisée."""
import csv
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QPlainTextEdit, QTabWidget, QVBoxLayout, QWidget

from .. import history, quarantine
from ..cleaner import human
from .common import DetailDialog, Page, btn, confirm, fmt_date, info
from .pages_scan import duration, sum_up
from .widgets import SelectAll, Table, label
from .workers import TaskWorker


def file_name(meta):
    """Nom du fichier, quel que soit le système qui a écrit le chemin."""
    return str(meta["original"]).replace("\\", "/").rsplit("/", 1)[-1]


def names(sel):
    """« facture.exe, jeu.exe et 3 autre(s) »"""
    return ", ".join(file_name(m) for _, m in sel[:3]) + (f" et {len(sel) - 3} autre(s)" if len(sel) > 3 else "")


def numbers(rep):
    """Résumé d'un rapport ; un rapport abîmé ou d'une ancienne version n'empêche pas la page de s'afficher."""
    s = rep["summary"]
    return {**s, **{k: s[k] if isinstance(s.get(k), (int, float)) else 0 for k in ("count", "malware", "suspect", "seconds")}}


def safe(x):
    """Un fichier peut s'appeler « =CMD(...) » : Excel exécuterait sa formule en ouvrant l'export."""
    x = "" if x is None else str(x)
    return "'" + x if x[:1] in ("=", "+", "-", "@", "\t", "\r") else x


class HistoryPage(Page):
    def __init__(self, app):
        super().__init__(app, "Historique des détections", "Quarantaine, journal des menaces et rapports d'analyse")
        self.tabs = QTabWidget()
        self.tabs.addTab(self._quar(), "Quarantaine")
        self.tabs.addTab(self._hist(), "Historique")
        self.tabs.addTab(self._reports(), "Rapports d'analyse")
        self.tabs.addTab(self._allow(), "Liste autorisée")
        self.tabs.currentChanged.connect(lambda _: self.on_show())
        self.body.addWidget(self.tabs, 1)

    def _wrap(self, *widgets, bar=None):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 12, 0, 0); v.setSpacing(12)
        if bar:
            v.addLayout(bar)
        for x in widgets:
            v.addWidget(x, 1)
        return w

    # ---------- quarantaine ----------
    def _quar(self):
        bar = QHBoxLayout()
        self.q_info = label("", muted=True, wrap=True); bar.addWidget(self.q_info, 1)
        self.q_table = Table(["Date", "Menace", "Emplacement d'origine", "Taille"], stretch_col=2, path_col=2, hint="Aucun fichier en quarantaine.")
        bar.addWidget(SelectAll(self.q_table))
        bar.addWidget(btn("Restaurer", "restore", slot=self._restore))
        bar.addWidget(btn("Supprimer", "trash", "Danger", slot=self._delete))
        bar.addWidget(btn("Tout supprimer", slot=self._delete_all))
        self.q_table.cellDoubleClicked.connect(lambda r, _: DetailDialog(self, {**self.q_table.item(r, 0).data(Qt.UserRole),
                                                                                "verdict": "EN QUARANTAINE"}).exec())
        return self._wrap(self.q_table, bar=bar)

    def _restore(self):
        sel = self.q_table.selected_data()
        if not sel:
            info(self, "Restaurer", "Cliquez d'abord sur les éléments à restaurer.")
        elif confirm(self, "Restaurer", f"Restaurer {names(sel)} à l'emplacement d'origine ?\n\nIls pourront à nouveau s'exécuter et seront "
                     "ajoutés à la liste autorisée : Malryx ne les signalera plus. À faire seulement si vous êtes sûr de vous.",
                     "Restaurer", True):
            self._run_restore({m["sha256"]: m for _, m in sel})

    def _run_restore(self, metas, folder=None):
        self.tabs.setEnabled(False)
        self._rw = TaskWorker(quarantine.restore_many, list(metas), settings=self.app.settings, folder=folder)
        self._rw.progress.connect(self.q_info.setText)
        self._rw.result.connect(lambda res: self._restored(metas, res, folder)); self._rw.start()

    def _restored(self, metas, res, folder=None):
        self.tabs.setEnabled(True)
        self.on_show()
        if isinstance(res, Exception):
            info(self, "Restaurer", str(res)); return
        for s, p, _ in res:
            if p:
                history.add("Quarantaine", metas[s], f"restauré vers {p}")
        left = {s: metas[s] for s, p, _ in res if not p}
        if not left:
            info(self, "Restaurer", f"{len(res)} élément(s) restauré(s)" + (f" dans {folder}." if folder else "."))
            return
        text = f"{len(left)} élément(s) non restauré(s) :\n" + "\n".join(
            f"• {file_name(metas[s])} : {why}" for s, p, why in [r for r in res if not r[1]][:6])
        if folder is None and confirm(self, "Restaurer", text + "\n\nLes restaurer dans un autre dossier ?", "Choisir un dossier"):
            d = QFileDialog.getExistingDirectory(self, "Dossier où restaurer les fichiers")
            if d:
                self._run_restore(left, d)
        elif folder:
            info(self, "Restaurer", text)

    def _delete(self):
        sel = self.q_table.selected_data()
        if not sel:
            info(self, "Supprimer", "Cliquez d'abord sur les éléments à supprimer.")
        else:
            self._erase([m for _, m in sel], f"Supprimer définitivement {names(sel)} ?", "Supprimer")

    def _delete_all(self):
        items = quarantine.list_items()
        if items:
            self._erase(items, f"Supprimer définitivement les {len(items)} éléments en quarantaine ?", "Tout supprimer")

    def _erase(self, items, question, button):
        if not confirm(self, "Quarantaine", question + "\nIls ne pourront plus être récupérés.", button, True):
            return
        failed = 0
        for m in items:
            try:
                quarantine.delete(m["sha256"])
                history.add("Quarantaine", m, "supprimé définitivement")
            except OSError:
                failed += 1
        self.on_show()
        if failed:
            info(self, "Quarantaine", f"{failed} élément(s) n'ont pas pu être supprimés (fichier utilisé par un autre programme ?).")

    # ---------- historique ----------
    def _hist(self):
        bar = QHBoxLayout(); bar.addStretch()
        bar.addWidget(btn("Exporter", "download", slot=self._export))
        bar.addWidget(btn("Effacer l'historique", "trash", slot=self._clear_hist))
        self.h_table = Table(["Date", "Source", "Menace", "Élément", "Action"], stretch_col=3, path_col=3, hint="Aucune détection pour l'instant.")
        self.h_table.cellDoubleClicked.connect(lambda r, _: DetailDialog(self, self.h_table.item(r, 0).data(Qt.UserRole)).exec())
        return self._wrap(self.h_table, bar=bar)

    def _export(self):
        p, _ = QFileDialog.getSaveFileName(self, "Exporter l'historique", "historique_malryx.csv", "CSV (*.csv)")
        if not p:
            return
        try:
            with open(p, "w", newline="", encoding="utf-8-sig", errors="replace") as f:
                w = csv.writer(f, delimiter=";")
                w.writerow(["date", "source", "menace", "verdict", "élément", "sha256", "action", "raisons"])
                for e in history.entries(None):
                    w.writerow([safe(x) for x in (e["date"], e["source"], e["threat"], e["verdict"], e["path"], e["sha256"], e["action"],
                                                  " | ".join(map(str, e["reasons"] or [])))])
        except OSError as e:
            info(self, "Exporter l'historique", f"Fichier non enregistré : {quarantine.explain(e)}.\nS'il est ouvert dans Excel, fermez-le.")

    def _clear_hist(self):
        if confirm(self, "Effacer", "Effacer tout l'historique des détections ?\nLa quarantaine n'est pas touchée.", "Effacer", True):
            try:
                history.clear()
            except OSError as e:
                info(self, "Effacer", quarantine.explain(e))
            self.on_show()

    # ---------- rapports ----------
    def _reports(self):
        w = QWidget(); h = QHBoxLayout(w); h.setContentsMargins(0, 12, 0, 0); h.setSpacing(12)
        self.r_table = Table(["Date", "Type", "Éléments", "Menaces", "Durée"], stretch_col=0, hint="Aucune analyse enregistrée.")
        self.r_table.setMinimumWidth(450)       # la date entière
        self.r_table.itemSelectionChanged.connect(self._show_report)
        h.addWidget(self.r_table, 1)
        self.r_text = QPlainTextEdit(); self.r_text.setReadOnly(True)
        self.r_text.setPlaceholderText("Cliquez sur une analyse pour lire son rapport.")
        h.addWidget(self.r_text, 1)
        return w

    def _show_report(self):
        sel = self.r_table.selected_data()
        if not sel:
            return
        rep = sel[0][1]
        s = numbers(rep)
        lines = [f"Analyse {s.get('mode', '')} – {fmt_date(rep['date'])}" + (" – arrêtée avant la fin" if s.get("cancelled") else ""),
                 sum_up(s), f"Menaces : {s['malware']}   Suspects : {s['suspect']}",
                 "Étapes : " + " → ".join(rep.get("stages") or [])]
        lines += [f"⚠ Étape en panne – {e}" for e in s.get("errors") or []] + [f"⚠ {n}" for n in s.get("notes") or []] + ["", "Détections :"]
        found = rep.get("detections") or []
        for d in found:
            lines.append(f"  [{d.get('verdict')}] {d.get('threat') or ''} – {d.get('path')}")
            lines += [f"      · {r}" for r in (d.get("reasons") or [])[:4]]
        if not found:
            lines.append("  Aucune")
        self.r_text.setPlainText("\n".join(lines))

    # ---------- liste autorisée ----------
    def _allow(self):
        bar = QHBoxLayout()
        bar.addWidget(label("Ces fichiers et dossiers ne sont jamais analysés ni signalés.", muted=True, wrap=True), 1)
        bar.addWidget(btn("Ajouter un dossier", "plus", slot=self._allow_dir))
        bar.addWidget(btn("Ajouter un fichier", "plus", slot=self._allow_file))
        self.a_table = Table(["Élément autorisé"], stretch_col=0, hint="Aucun élément autorisé.")
        bar.addWidget(SelectAll(self.a_table))
        bar.addWidget(btn("Retirer", "minus", slot=self._allow_rm))
        return self._wrap(self.a_table, bar=bar)

    def _allow_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Dossier à autoriser")
        if d and (len(Path(d).parts) > 1 or confirm(self, "Liste autorisée", f"Autoriser {d} entièrement ?\nPlus rien ne sera analysé sur ce "
                                                    "disque : un malware y serait invisible.", "Autoriser", True)):
            self._allowed([d])

    def _allow_file(self):
        self._allowed(QFileDialog.getOpenFileNames(self, "Fichiers à autoriser")[0])

    def _allowed(self, paths):
        self.app.settings.allow([str(Path(p)) for p in paths])
        self.on_show(); self.app.refresh_all()

    def _allow_rm(self):
        self.app.settings.disallow([d for _, d in self.a_table.selected_data()])
        self.on_show()

    # ---------- rafraîchissement ----------
    def on_show(self):
        i = self.tabs.currentIndex()
        if i == 0:
            items = quarantine.list_items()
            self.q_table.setRowCount(0)
            for m in items:
                self.q_table.add_row([fmt_date(m["date"]), m.get("threat") or (m.get("reasons") or ["?"])[0],
                                      m["original"], human(m.get("size"))], data=m)
            self.q_info.setText(f"{len(items)} élément(s) isolé(s) et chiffré(s) : ils ne peuvent plus s'exécuter." if items else "")
        elif i == 1:
            self.h_table.setRowCount(0)
            for e in history.entries():
                self.h_table.add_row([fmt_date(e["date"]), e["source"], e["threat"], e["path"], e["action"]], data=e)
        elif i == 2:
            self.r_table.setRowCount(0)
            for rep in history.reports():
                s = numbers(rep)
                self.r_table.add_row([fmt_date(rep["date"]), s.get("mode", ""), s["count"], s["malware"] + s["suspect"],
                                      duration(s["seconds"])], data=rep)
        else:
            self.a_table.setRowCount(0)
            for e in self.app.settings["exclusions"]:
                self.a_table.add_row([e], data=e)
