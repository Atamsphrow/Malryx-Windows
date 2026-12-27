"""Page Nettoyage : fichiers inutiles (standard + approfondi), doublons, gros fichiers, restes de désinstallation."""
import os
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QTabWidget, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from .. import cleaner, diskspace, elevate, winsys
from .common import Page, btn, confirm, info
from .theme import C, icon
from .widgets import Hint, SelectAll, Table, label
from .workers import TaskWorker

H = cleaner.human


class CleanupPage(Page):
    def __init__(self, app):
        super().__init__(app, "Nettoyage", "Libérez de l'espace disque sans toucher à vos documents")
        self.j_before = ""
        self.d_groups, self.jobs = [], {}
        self.tabs = QTabWidget()
        self.tabs.addTab(self._junk(), "Fichiers inutiles")
        self.tabs.addTab(self._dups(), "Doublons")
        self.tabs.addTab(self._big(), "Gros fichiers")
        self.tabs.addTab(self._left(), "Restes de désinstallation")
        self.body.addWidget(self.tabs, 1)

    def _box(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 12, 0, 0); v.setSpacing(12)
        return w, v

    def _checkable(self, table, row, checked):
        it = table.item(row, 0)
        it.setFlags(it.flags() | Qt.ItemIsUserCheckable)
        it.setCheckState(Qt.Checked if checked else Qt.Unchecked)

    def _checked(self, table):
        return [d for r, d in table.all_data() if table.item(r, 0).checkState() == Qt.Checked]

    def _search(self, button, status, hint, done, fn, *args):
        """Recherche en arrière-plan. Pendant ce temps le bouton devient « Arrêter » : ce qui a déjà été trouvé est affiché."""
        w = self.jobs.get(button)
        if w and w.isRunning():
            w.cancel()
            button.setEnabled(False); status.setText("Arrêt…")
            return
        text = button.text()
        button.setText("Arrêter")

        def finished(res):
            button.setText(text); button.setEnabled(True)
            hint.setText("" if isinstance(res, Exception) else "Rien trouvé.")
            if isinstance(res, Exception):
                status.setText(f"Recherche impossible : {res}")
            else:
                done(res)
                if w.cancelled():
                    status.setText(f"Recherche arrêtée avant la fin · {status.text()}")
        w = self.jobs[button] = TaskWorker(fn, *args)
        w.progress.connect(status.setText)
        w.result.connect(finished)
        status.setText("Recherche…"); hint.setText("Recherche en cours…")
        w.start()

    # ------------------------------------------------------------------ fichiers inutiles
    def _junk(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.j_info = label("Temporaires, caches des navigateurs, miniatures, rapports d'erreurs, corbeille.", muted=True, wrap=True)
        top.addWidget(self.j_info, 1)
        self.j_deep = QCheckBox("Nettoyage approfondi"); self.j_deep.setToolTip(
            "Ajoute Windows.old, journaux de Windows, cache de distribution, vidages mémoire et composants obsolètes (DISM). Administrateur requis.")
        top.addWidget(self.j_deep)
        self.j_an = btn("Analyser", "search", slot=lambda: self._junk_scan())
        self.j_go = btn("  Nettoyer", "trash", "Primary", slot=self._junk_clean); self.j_go.setEnabled(False)
        v.addLayout(top)
        self.j_table = Table(["", "Catégorie", "Fichiers", "Taille", "Type"], stretch_col=1,
                             hint="Cliquez sur « Analyser » pour voir la place que vous pouvez libérer.")
        self.j_all = SelectAll(self.j_table)
        for b in (self.j_an, self.j_all, self.j_go):
            top.addWidget(b)
        self.j_table.setColumnWidth(0, 34)
        v.addWidget(self.j_table, 1)
        return w

    def _junk_scan(self, before=""):
        self.j_before = before or ""            # résultat du nettoyage, gardé affiché après la nouvelle analyse
        self.j_an.setEnabled(False); self.j_go.setEnabled(False)
        self.j_info.setText("Analyse…"); self.j_table.hint.setText("Analyse en cours…")
        deep = self.j_deep.isChecked()
        self._jw = TaskWorker(lambda progress: cleaner.analyse(deep))
        self._jw.result.connect(self._junk_list); self._jw.start()

    @staticmethod
    def _lost(items):
        """Avertissement si Windows ne peut pas mettre certains éléments à la Corbeille (clé USB, fichier énorme…)."""
        lost = diskspace.lost_for_good(items)
        if not lost:
            return ""
        return (f"\n\n⚠ {len(lost)} élément(s) seront supprimés DÉFINITIVEMENT, car la Corbeille ne peut pas les recevoir (trop gros, "
                "ou sur un lecteur sans Corbeille) :\n" + "\n".join(f"• {os.path.basename(p) or p}" for p in lost[:5]) +
                (f"\n… et {len(lost) - 5} autre(s)" if len(lost) > 5 else ""))

    def _recycle(self, title, button, then, fn, *args):
        """Corbeille en arrière-plan (la demande d'autorisation de Windows ne doit pas figer la fenêtre).
        `fn` renvoie (nombre d'éléments supprimés, [(chemin, raison)])."""
        button.setEnabled(False)

        def done(r):
            button.setEnabled(True)
            if isinstance(r, Exception):
                info(self, title, str(r)); return
            then()
            self.app.log(f"{title} : {r[0]} fichier(s) supprimé(s)")
            info(self, title, f"{r[0]} fichier(s) envoyé(s) à la Corbeille." + diskspace.explain_errors(r[1]))
        self._rw = TaskWorker(fn, *args)
        self._rw.result.connect(done); self._rw.start()

    def _junk_list(self, res):
        self.j_an.setEnabled(True)
        if isinstance(res, Exception):
            self.j_info.setText(str(res)); self.j_table.hint.setText(""); return
        self.j_table.setRowCount(0)
        total = 0
        for c in res:
            r = self.j_table.add_row(["", c["name"], c["count"] if c["count"] is not None else "—",
                                      c.get("note") or H(c["size"]), "Approfondi" if c.get("deep") else "Standard"], data=c)
            self._checkable(self.j_table, r, (c["size"] > 0 or c.get("note")) and "Windows Update" not in c["name"])
            total += c["size"]
        self.j_info.setText(f"{self.j_before}{H(total)} peuvent être libérés.")
        self.j_go.setEnabled(bool(res))

    def _junk_clean(self):
        names = [d["name"] for d in self._checked(self.j_table)]
        ask = "\n\nWindows vous demandera l'autorisation pour nettoyer ses propres dossiers." if (
            elevate.available() and any(map(cleaner.wants_admin, names))) else ""
        risky = [n for n in names if n in cleaner.PERSONAL]
        if risky:
            ask = ("\n\n⚠ " + " et ".join(risky) + " : vos fichiers qui s'y trouvent encore ne pourront plus être récupérés.") + ask
        if not names:
            info(self, "Nettoyage", "Cochez d'abord les catégories à nettoyer."); return
        if not confirm(self, "Nettoyage", f"Supprimer définitivement les fichiers de {len(names)} catégorie(s) ?{ask}", "Nettoyer", bool(risky)):
            return
        self.j_go.setEnabled(False)
        self.j_an.setEnabled(False)
        self._jw2 = TaskWorker(cleaner.clean_all, names)
        self._jw2.progress.connect(self.j_info.setText)
        self._jw2.result.connect(self._junk_done)
        self._jw2.start()

    def _junk_done(self, r):
        msg = f"Échec : {r}" if isinstance(r, Exception) else f"{H(r[0])} libérés" + (f" · {r[1]}" if r[1] else "")
        self.app.log(f"Nettoyage : {msg}")
        self._junk_scan(msg + ". ")

    # ------------------------------------------------------------------ doublons
    def _dups(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.d_info = label("Recherche les fichiers identiques (contenu, pas seulement le nom) dans Bureau, Documents, "
                            "Téléchargements, Images, Vidéos et Musique. Le plus ancien de chaque groupe est conservé. "
                            "Double-cliquez sur un fichier pour ouvrir son emplacement.", muted=True, wrap=True)
        v.addWidget(self.d_info); top.addStretch()
        top.addWidget(btn("Ajouter un dossier", "folder", slot=self._dup_folder))
        self.d_an = btn("Rechercher", "search", slot=self._dup_scan)
        self.d_go = btn("  Supprimer les copies cochées", "trash", "Primary", slot=self._dup_clean); self.d_go.setEnabled(False)
        v.addLayout(top)
        self.d_tree = QTreeWidget()
        self.d_all = SelectAll(self.d_tree, keep=lambda it: it.data(0, Qt.UserRole + 1))      # jamais l'original
        for b in (self.d_an, self.d_all, self.d_go):
            top.addWidget(b)
        self.d_tree.setHeaderLabels(["Fichier", "Taille", "Modifié le"])
        self.d_hint = Hint(self.d_tree, "Cliquez sur « Rechercher » pour trouver les fichiers en double.")
        hh = self.d_tree.header(); hh.setStretchLastSection(False)
        hh.setSectionResizeMode(QHeaderView.ResizeToContents); hh.setSectionResizeMode(0, QHeaderView.Stretch)
        self.d_tree.setTextElideMode(Qt.ElideMiddle)        # chemin trop long : le nom du fichier reste visible
        self.d_tree.setStyleSheet(f"QTreeWidget{{background:{C['card']};border:1px solid {C['border']};border-radius:12px}}"
                                  f"QHeaderView::section{{background:{C['card']};color:{C['muted']};border:none;padding:8px}}")
        self.d_tree.itemDoubleClicked.connect(lambda it, _: it.data(0, Qt.UserRole) and winsys.open_location(it.data(0, Qt.UserRole)))
        v.addWidget(self.d_tree, 1)
        self.dup_roots = None
        return w

    def _dup_folder(self):
        d = QFileDialog.getExistingDirectory(self, "Dossier où chercher les doublons")
        if d:
            self.dup_roots = winsys.unique_dirs((self.dup_roots or diskspace.user_roots()) + [Path(d)])
            self.d_info.setText("Dossiers : " + ", ".join(str(p) for p in self.dup_roots))

    def _dup_scan(self):
        if self.d_an not in self.jobs or not self.jobs[self.d_an].isRunning():
            self.d_tree.clear(); self.d_go.setEnabled(False)
        self._search(self.d_an, self.d_info, self.d_hint, self._dup_list, diskspace.find_duplicates, self.dup_roots)

    def _dup_list(self, groups):
        self.d_groups = groups
        self.d_tree.clear()
        self.d_info.setText(f"{len(groups)} groupe(s) de doublons · {H(sum(g['waste'] for g in groups))} récupérables" if groups
                            else "Aucun doublon.")
        for g in groups:
            top = QTreeWidgetItem([f"{Path(g['keep']).name}  ({len(g['files'])} exemplaires)", H(g["size"]), ""])
            top.setIcon(0, icon("list", C["accent"], 16))
            self.d_tree.addTopLevelItem(top)
            for f in g["files"]:
                ch = QTreeWidgetItem([f, H(g["size"]), f"{datetime.fromtimestamp(g['stamps'][f][1] / 1e9):%d/%m/%Y}"])
                ch.setData(0, Qt.UserRole, f); ch.setData(0, Qt.UserRole + 1, f == g["keep"]); ch.setToolTip(0, f)
                ch.setCheckState(0, Qt.Unchecked if f == g["keep"] else Qt.Checked)
                if f == g["keep"]:
                    ch.setForeground(0, QColor(C["ok"])); ch.setToolTip(0, f"Original conservé (le plus ancien)\n{f}")
                top.addChild(ch)
            top.setExpanded(len(groups) < 40)
        self.d_go.setEnabled(bool(groups))

    def _dup_clean(self):
        picks, full = [], 0
        for i, g in enumerate(self.d_groups):
            top = self.d_tree.topLevelItem(i)
            sel = [k.data(0, Qt.UserRole) for k in map(top.child, range(top.childCount())) if k.checkState(0) == Qt.Checked]
            full += len(sel) == len(g["files"])
            if sel:
                picks.append((g, sel))
        n = sum(len(sel) for _, sel in picks) - full
        if not n:
            info(self, "Doublons", "Cochez d'abord les copies à supprimer."); return
        msg = f"Envoyer {n} copie(s) à la Corbeille ?" + self._lost([(f, g["size"]) for g, sel in picks for f in sel])
        if full:
            msg += f"\n\n{full} groupe(s) étaient entièrement cochés : un exemplaire de chacun est conservé."
        if confirm(self, "Doublons", msg, "Supprimer", "DÉFINITIVEMENT" in msg):
            self._recycle("Doublons", self.d_go, self._dup_prune, self._dup_delete, picks)

    @staticmethod
    def _dup_delete(picks, progress):
        """Chaque copie est comparée une dernière fois juste avant : un fichier modifié depuis la recherche n'est pas supprimé."""
        progress("Dernière vérification…")
        safe, kept = diskspace.still_duplicates(picks)
        ok, errors = diskspace.recycle_all(safe, progress)
        whole = {f for g, sel in picks if len(sel) == len(g["files"]) for f in sel}
        return ok, errors + [(f, "modifié ou déplacé depuis la recherche : conservé") for f in kept if f not in whole]

    def _dup_prune(self):
        """Retire de la liste ce qui vient d'être supprimé, sans tout rechercher une seconde fois."""
        groups = []
        for g in self.d_groups:
            left = [f for f in g["files"] if os.path.lexists(f)]
            if len(left) > 1:
                groups.append({**g, "files": left, "keep": left[0], "waste": g["size"] * (len(left) - 1)})
        self._dup_list(groups)

    # ------------------------------------------------------------------ gros fichiers
    def _big(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.b_info = label("Les plus gros fichiers de votre dossier personnel et des autres disques.", muted=True, wrap=True)
        v.addWidget(self.b_info); top.addStretch()
        self.b_min = QComboBox(); self.b_min.addItems(["> 100 Mo", "> 500 Mo", "> 1 Go"]); self.b_min.setCurrentIndex(0)
        top.addWidget(self.b_min)
        self.b_an = btn("Rechercher", "search", slot=self._big_scan)
        top.addWidget(self.b_an)
        top.addWidget(btn("Ouvrir l'emplacement", "folder", slot=lambda: self._loc(self.b_table)))
        v.addLayout(top)
        self.b_table = Table(["", "Fichier", "Taille", "Dernière utilisation"], stretch_col=1, path_col=1,
                             hint="Cliquez sur « Rechercher » pour trouver ce qui prend le plus de place.")
        self.b_go = btn("  Corbeille", "trash", "Primary", slot=self._big_clean)
        top.addWidget(SelectAll(self.b_table)); top.addWidget(self.b_go)
        self.b_table.setColumnWidth(0, 34)
        v.addWidget(self.b_table, 1)
        return w

    def _big_scan(self):
        self._search(self.b_an, self.b_info, self.b_table.hint, self._big_list, diskspace.find_big_files, None,
                     (100, 500, 1024)[self.b_min.currentIndex()])

    def _big_list(self, res):
        self.b_table.setRowCount(0)
        for f in res:
            age = f["age_days"]
            r = self.b_table.add_row(["", f["path"], H(f["size"]), f"il y a {age} jour(s)" if age else "aujourd'hui"], data=f)
            self._checkable(self.b_table, r, False)
            if age > 365:
                self.b_table.item(r, 3).setForeground(QColor(C["warn"]))
        self.b_info.setText(f"{len(res)} fichier(s) · {H(sum(f['size'] for f in res))} · en orange : inutilisés depuis plus d'un an" if res
                            else "Aucun fichier de cette taille.")

    def _big_clean(self):
        sel = self._checked(self.b_table)
        if not sel:
            info(self, "Gros fichiers", "Cochez d'abord les fichiers à supprimer."); return
        lost = self._lost([(f["path"], f["size"]) for f in sel])
        if confirm(self, "Gros fichiers", f"Envoyer {len(sel)} fichier(s) ({H(sum(f['size'] for f in sel))}) à la Corbeille ?{lost}",
                   "Supprimer", bool(lost)):
            self._recycle("Gros fichiers", self.b_go, lambda: self._big_list(
                [f for _, f in self.b_table.all_data() if os.path.lexists(f["path"])]), diskspace.recycle_all, [f["path"] for f in sel])

    def _loc(self, table):
        sel = table.selected_data()
        if not sel:
            info(self, "Ouvrir l'emplacement", "Cliquez d'abord sur une ligne du tableau.")
        elif os.path.lexists(sel[0][1]["path"]):
            winsys.open_location(sel[0][1]["path"])
        else:
            info(self, "Ouvrir l'emplacement", "Cet élément n'est pas un fichier du disque (clé de registre) ou n'existe plus.")

    # ------------------------------------------------------------------ restes de désinstallation
    def _left(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.l_info = label("Dossiers et clés de registre laissés par des logiciels désinstallés, inutilisés depuis plus de 90 jours. "
                            "Tout est sauvegardé avant suppression (Corbeille + export .reg).", muted=True, wrap=True)
        v.addWidget(self.l_info); top.addStretch()
        self.l_an = btn("Rechercher", "search", slot=self._left_scan)
        top.addWidget(self.l_an)
        top.addWidget(btn("Ouvrir l'emplacement", "folder", slot=lambda: self._loc(self.l_table)))
        v.addLayout(top)
        self.l_table = Table(["", "Type", "Emplacement", "Taille", "Inutilisé depuis"], stretch_col=2, path_col=2,
                             hint="Cliquez sur « Rechercher » pour trouver ce que vos anciens logiciels ont laissé.")
        self.l_go = btn("  Supprimer la sélection", "trash", "Primary", slot=self._left_clean)
        top.addWidget(SelectAll(self.l_table)); top.addWidget(self.l_go)
        self.l_table.setColumnWidth(0, 34)
        v.addWidget(self.l_table, 1)
        return w

    def _left_scan(self):
        if not winsys.IS_WIN:
            self.l_info.setText("Disponible sous Windows uniquement."); return
        self._search(self.l_an, self.l_info, self.l_table.hint, self._left_list, diskspace.find_leftovers)

    def _left_list(self, res):
        self.l_table.setRowCount(0)
        for it in res:
            r = self.l_table.add_row(["", it["kind"].capitalize(), it["path"], H(it["size"]) if it["size"] else "—",
                                      f"{it['age_days']} jours" if it["age_days"] else "—"], data=it)
            self._checkable(self.l_table, r, False)
        self.l_info.setText(f"{len(res)} reste(s) trouvé(s) · {H(sum(i['size'] for i in res))}. Cochez ceux que vous reconnaissez "
                            "comme appartenant à un logiciel désinstallé." if res else "Aucun reste de désinstallation.")

    def _left_clean(self):
        sel = self._checked(self.l_table)
        if not sel:
            info(self, "Restes de désinstallation", "Cochez d'abord les éléments à supprimer."); return
        lost = self._lost([(i["path"], i["size"]) for i in sel if i["kind"] == "dossier"])
        if confirm(self, "Restes de désinstallation", f"Supprimer {len(sel)} élément(s) ?\n"
                   f"Les dossiers vont à la Corbeille et les clés de registre sont exportées dans le dossier de Malryx.{lost}", "Supprimer", True):
            self.l_go.setEnabled(False)
            self._lw2 = TaskWorker(diskspace.remove_leftovers, sel)
            self._lw2.progress.connect(self.l_info.setText)
            self._lw2.result.connect(lambda r: self._left_done(sel, r)); self._lw2.start()

    def _left_done(self, sel, r):
        self.l_go.setEnabled(True)
        if isinstance(r, Exception):
            info(self, "Restes de désinstallation", str(r)); return
        gone = {i["path"] for i in sel} - {p for p, _ in r[1]}
        self._left_list([i for _, i in self.l_table.all_data() if i["path"] not in gone])
        self.app.log(f"Restes de désinstallation : {r[0]} élément(s) supprimé(s)")
        info(self, "Restes de désinstallation", f"{r[0]} élément(s) supprimé(s)." + diskspace.explain_errors(r[1]))
