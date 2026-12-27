"""Page Confidentialité : traces de navigation, télémétrie et publicités, webcam/micro, destructeur de fichiers."""
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QCheckBox, QFileDialog, QHBoxLayout, QListWidget, QListWidgetItem, QSpinBox,
                               QTabWidget, QVBoxLayout, QWidget)

from .. import cleaner, elevate, privacy, winsys
from ..settings import norm
from .common import Page, btn, confirm, fmt_date, info, scrolled
from .theme import C, icon
from .widgets import Card, Hint, SelectAll, SettingRow, Table, Toggle, icon_label, label
from .workers import FuncWorker, TaskWorker, busy

H = cleaner.human
KINDS = ["Historique", "Cache", "Sessions", "Cookies"]


class DropList(QListWidget):
    """Liste où l'on peut glisser des fichiers et des dossiers depuis l'Explorateur."""
    dropped = Signal(list)

    def __init__(self):
        super().__init__()
        self.setAcceptDrops(True)
        self.setSelectionMode(QListWidget.ExtendedSelection)

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
    dragMoveEvent = dragEnterEvent

    def dropEvent(self, e):
        e.setDropAction(Qt.CopyAction); e.accept()          # jamais « déplacer » : l'Explorateur supprimerait l'original
        self.dropped.emit([u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()])


class PrivacyPage(Page):
    def __init__(self, app):
        super().__init__(app, "Confidentialité", "Effacez vos traces et reprenez le contrôle de vos données")
        self.t_said = ""            # résultat du dernier nettoyage, gardé affiché après l'actualisation du tableau
        self.tabs = QTabWidget()
        self.tabs.addTab(self._traces(), "Navigation")
        self.tabs.addTab(self._telemetry(), "Télémétrie et publicités")
        self.tabs.addTab(self._devices(), "Webcam et micro")
        self.tabs.addTab(self._shredder(), "Destructeur de fichiers")
        self.tabs.currentChanged.connect(self._tab)
        self.body.addWidget(self.tabs, 1)

    def _box(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 12, 0, 0); v.setSpacing(12)
        return w, v

    def _tab(self, i):
        [self._load_traces, self._load_tweaks, self._load_devices, lambda: None][i]()

    def on_show(self):
        self._tab(self.tabs.currentIndex())

    # ------------------------------------------------------------------ navigation
    def _traces(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.t_info = label("", muted=True, wrap=True); v.addWidget(self.t_info); top.addStretch()
        self.t_kinds = {}
        for k in KINDS:
            cb = QCheckBox(k); cb.setChecked(k != "Cookies" or self.app.settings["traces_cookies"])
            if k == "Cookies":
                cb.setToolTip("Effacer les cookies vous déconnecte de vos sites (Gmail, Facebook…).")
                cb.toggled.connect(lambda val: self.app.settings.__setitem__("traces_cookies", val))
            self.t_kinds[k] = cb; top.addWidget(cb)
        v.addLayout(top)
        self.t_table = Table(["", "Navigateur", "Historique", "Cache", "Sessions", "Cookies", "État"], stretch_col=1,
                             hint="Recherche des navigateurs…")
        top.addWidget(btn("Actualiser", "refresh", slot=lambda: self._load_traces()))
        top.addWidget(SelectAll(self.t_table))
        self.t_go = btn("  Effacer", "trash", "Primary", slot=self._clean_traces)
        top.addWidget(self.t_go)
        self.t_table.setColumnWidth(0, 34)
        v.addWidget(self.t_table, 1)
        v.addWidget(label("Les mots de passe enregistrés et les favoris ne sont jamais supprimés.", muted=True))
        return w

    def _load_traces(self):
        if busy(getattr(self, "_tw", None), self._load_traces):
            return
        self._tw = FuncWorker(privacy.browser_traces); self._tw.result.connect(self._traces_loaded); self._tw.start()

    def _traces_loaded(self, res):
        self.t_table.hint.setText("" if isinstance(res, Exception) else "Aucun navigateur détecté.")
        if isinstance(res, Exception):
            self.t_info.setText(str(res)); return
        self.t_table.setRowCount(0)
        for b in res:
            r = self.t_table.add_row(["", b["browser"]] + [H(b["items"].get(k, 0)) for k in KINDS] +
                                     ["Ouvert : à fermer" if b["running"] else "Fermé"], data=b)
            it = self.t_table.item(r, 0); it.setFlags(it.flags() | Qt.ItemIsUserCheckable); it.setCheckState(Qt.Checked)
            self.t_table.item(r, 6).setForeground(QColor(C["warn"] if b["running"] else C["ok"]))
        self.t_info.setText(self.t_said + (f"{len(res)} navigateur(s) détecté(s)." if res else "Aucun navigateur détecté."))
        self.t_said = ""

    def _clean_traces(self):
        kinds = [k for k, cb in self.t_kinds.items() if cb.isChecked()]
        sel = [d for r, d in self.t_table.all_data() if self.t_table.item(r, 0).checkState() == Qt.Checked]
        if not kinds or not sel:
            info(self, "Navigation", "Cochez au moins un navigateur et un type de traces."); return
        if "Cookies" in kinds and not confirm(self, "Cookies", "Effacer les cookies vous déconnectera de vos sites (Gmail, Facebook…).\n"
                                              "Continuer ?", "Effacer aussi les cookies"):
            return
        running = [b["browser"] for b in sel if b["running"]]
        if running and not confirm(self, "Navigateurs ouverts", f"Fermez d'abord : {', '.join(running)}.\n"
                                   "Continuer avec les autres navigateurs ?", "Continuer"):
            return

        def work(progress):
            freed, skipped = 0, []
            for b in sel:
                progress(f"Nettoyage de {b['browser']}…")
                try:
                    freed += privacy.clean_browser(b["browser"], kinds)
                except RuntimeError:
                    skipped.append(b["browser"])
            return freed, skipped
        self.t_go.setEnabled(False)
        self._tw2 = TaskWorker(work); self._tw2.progress.connect(self.t_info.setText)
        self._tw2.result.connect(self._traces_cleaned)
        self._tw2.start()

    def _traces_cleaned(self, r):
        self.t_go.setEnabled(True)
        self.t_said = f"Échec : {r}. " if isinstance(r, Exception) else f"{H(r[0])} de traces effacées" + (
            f" · ignorés (ouverts) : {', '.join(r[1])}" if r[1] else "") + ". "
        self.app.log(f"Confidentialité : {self.t_said}")
        self._load_traces()

    # ------------------------------------------------------------------ télémétrie
    def _telemetry(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.tl_info = label("Chaque réglage est réversible : Malryx sauvegarde la valeur d'origine.", muted=True, wrap=True)
        top.addWidget(self.tl_info, 1)
        self.tl_btns = [btn("  Tout appliquer", "shield-check", "Primary", slot=lambda: self._tweak_all(True)),
                        btn("Tout restaurer", "restore", slot=lambda: self._tweak_all(False))]
        for b in self.tl_btns:
            top.addWidget(b)
        v.addLayout(top)
        self.tl_card = Card(spacing=0)
        self.tl_rows = {}
        for tid, title, desc, *_rest in privacy.TWEAKS:
            admin = _rest[-1]
            tg = Toggle(False)
            tg.toggled.connect(lambda val, t=tid: self._tweak(t, val))
            row = SettingRow(title + ("  (administrateur)" if admin else ""), desc, tg)
            self.tl_rows[tid] = tg
            self.tl_card.lay.addWidget(row)
        v.addWidget(scrolled(self.tl_card), 1)
        return w

    def _load_tweaks(self):
        if busy(getattr(self, "_twk", None), self._load_tweaks):        # un changement est en cours : attendre son résultat
            return
        self.tweaks = privacy.tweak_states()
        for t in self.tweaks:
            tg = self.tl_rows[t["id"]]
            tg.setChecked(t["applied"]); tg.setEnabled(t["available"])
        for b in self.tl_btns:
            b.setEnabled(any(t["available"] for t in self.tweaks))
        self.tl_info.setText(f"{sum(t['applied'] for t in self.tweaks)}/{len(self.tweaks)} protections actives. Chaque réglage est "
                             "réversible : Malryx sauvegarde la valeur d'origine." + ("" if winsys.is_admin() else
                             " Pour les réglages « administrateur », Windows vous demandera l'autorisation."))

    def _tweak(self, tid, val):
        self._apply_tweaks([tid], val)

    def _tweak_all(self, val):
        ids = [t["id"] for t in self.tweaks if t["available"] and t["applied"] != val]
        if ids:
            self._apply_tweaks(ids, val)

    def _apply_tweaks(self, ids, val):
        for w in (*self.tl_btns, *self.tl_rows.values()):
            w.setEnabled(False)

        def done(failed):
            self._load_tweaks()
            if isinstance(failed, Exception):
                info(self, "Confidentialité", f"Impossible de modifier ces réglages : {failed}"); return
            self.app.log(f"Confidentialité : {len(ids) - len(failed)} réglage(s) {'appliqué(s)' if val else 'restauré(s)'}")
            if failed:
                titles = {t["id"]: t["title"] for t in self.tweaks}
                info(self, "Confidentialité", f"{len(failed)} réglage(s) non modifié(s) :\n" +
                     "\n".join(f"• {titles[tid]} : {why}" for tid, why in failed.items()))
        self._twk = TaskWorker(privacy.apply_tweaks, ids, val)
        self._twk.progress.connect(self.tl_info.setText)
        self._twk.result.connect(done); self._twk.start()

    # ------------------------------------------------------------------ webcam / micro
    def _devices(self):
        w, v = self._box()
        c = Card(spacing=0)
        tg = Toggle(self.app.settings["camera_monitor"])
        tg.toggled.connect(lambda val: self.app.settings.__setitem__("camera_monitor", val))
        c.lay.addWidget(SettingRow("Alerte d'accès à la webcam et au micro",
                                   "Malryx vous prévient dès qu'une application allume la caméra ou le micro.", tg))
        v.addWidget(c)
        hh = QHBoxLayout(); hh.setSpacing(16)
        none = "Aucune application ne s'en est servie." if winsys.IS_WIN else "Disponible sous Windows."
        self.cam = Table(["Application", "Dernière utilisation", "État"], stretch_col=0, hint=none)
        self.mic = Table(["Application", "Dernière utilisation", "État"], stretch_col=0, hint=none)
        for title, t in (("Webcam", self.cam), ("Microphone", self.mic)):
            cc = Card()
            r = QHBoxLayout(); r.addWidget(icon_label("eye" if title == "Webcam" else "pulse", C["accent"], 20))
            r.addWidget(label(title, "Section")); r.addStretch()
            r.addWidget(btn("Avec / sans alerte", slot=lambda _=False, tb=t: self._allow(tb)))
            cc.lay.addLayout(r); cc.lay.addWidget(t)
            hh.addWidget(cc, 1)
        v.addLayout(hh, 1)
        r = QHBoxLayout()
        r.addWidget(label("Pour retirer l'accès à une application :", muted=True))
        r.addWidget(btn("Paramètres de la caméra", slot=lambda: winsys.open_uri("ms-settings:privacy-webcam")))
        r.addWidget(btn("Paramètres du micro", slot=lambda: winsys.open_uri("ms-settings:privacy-microphone")))
        r.addStretch()
        v.addLayout(r)
        return w

    def _load_devices(self):
        allowed = {x.lower() for x in self.app.settings["camera_allowed"]}
        for dev, t in (("webcam", self.cam), ("microphone", self.mic)):
            items = privacy.device_access(dev)
            t.refill([([a["app"], fmt_date(a["last"].isoformat()) if a["last"] else "—",
                        " · ".join(filter(None, ("EN COURS" if a["in_use"] else "", "sans alerte" if a["name"].lower() in allowed else "")))], a)
                      for a in items], key=lambda a: a["app"])
            for r, a in enumerate(items):
                if a["in_use"]:
                    t.item(r, 2).setForeground(QColor(C["bad"]))

    def _allow(self, table):
        names = [d["name"] for _, d in table.selected_data()]
        if not names:
            info(self, "Webcam et micro", "Cliquez d'abord sur une application."); return
        have = self.app.settings["camera_allowed"]
        low = {x.lower() for x in have}
        if all(n.lower() in low for n in names):        # déjà autorisées : l'alerte est rétablie
            gone = {n.lower() for n in names}
            self.app.settings["camera_allowed"] = [x for x in have if x.lower() not in gone]
        else:
            self.app.settings["camera_allowed"] = have + [n for n in names if n.lower() not in low]
        self._load_devices()

    # ------------------------------------------------------------------ destructeur
    def _shredder(self):
        w, v = self._box()
        self.sh_warn = label("", wrap=True)
        v.addWidget(self.sh_warn)
        top = QHBoxLayout()
        top.addWidget(label("Les fichiers détruits sont écrasés par des données aléatoires puis supprimés : "
                            "ils ne passent pas par la Corbeille et ne sont pas récupérables.", muted=True, wrap=True), 1)
        top.addWidget(btn("Ajouter des fichiers", "plus", slot=self._sh_files))
        top.addWidget(btn("Ajouter un dossier", "folder", slot=self._sh_dir))
        top.addWidget(btn("Retirer", "minus", slot=lambda: [self.sh_list.takeItem(self.sh_list.row(i)) for i in self.sh_list.selectedItems()]))
        v.addLayout(top)
        self.sh_list = DropList(); self.sh_list.dropped.connect(self._sh_add)
        Hint(self.sh_list, "Glissez ici les fichiers ou les dossiers à détruire, ou choisissez-les avec les boutons ci-dessus.")
        v.addWidget(self.sh_list, 1)
        bot = QHBoxLayout()
        bot.addWidget(label("Passes d'écrasement :", muted=True))
        self.sh_pass = QSpinBox(); self.sh_pass.setRange(1, 7); self.sh_pass.setValue(self.app.settings["shred_passes"])
        self.sh_pass.valueChanged.connect(lambda val: self.app.settings.__setitem__("shred_passes", val))
        bot.addWidget(self.sh_pass); bot.addStretch()
        self.sh_info = label("", muted=True); bot.addWidget(self.sh_info)
        self.sh_go = btn("  Détruire définitivement", "trash", "Danger", slot=self._shred)
        bot.addWidget(self.sh_go)
        v.addLayout(bot)
        return w

    def _sh_add(self, paths):
        here = {norm(self.sh_list.item(i).text()) for i in range(self.sh_list.count())}
        paths = [str(Path(p)) for p in paths if p and norm(p) not in here]
        refused = [p for p in paths if elevate.forbidden(p)]
        for p in paths:
            if p not in refused:
                self.sh_list.addItem(QListWidgetItem(icon("folder" if Path(p).is_dir() else "list", C["muted"], 16), p))
        if refused:
            info(self, "Destructeur", "Malryx refuse de détruire un dossier essentiel (disque entier, Windows, dossier personnel) :\n" +
                 "\n".join(f"• {p}" for p in refused[:5]))
        if len(paths) > len(refused):
            self._sw = FuncWorker(privacy.is_ssd, next(p for p in paths if p not in refused))
            self._sw.result.connect(lambda ssd: self.sh_warn.setText(
                "⚠ Ce fichier est sur un SSD : à cause de la gestion interne des SSD (wear leveling), une copie peut subsister "
                "physiquement. Pour une confidentialité totale sur SSD, utilisez le chiffrement BitLocker." if ssd is True else ""))
            self._sw.start()

    def _sh_files(self):
        self._sh_add(QFileDialog.getOpenFileNames(self, "Fichiers à détruire")[0])

    def _sh_dir(self):
        self._sh_add([QFileDialog.getExistingDirectory(self, "Dossier à détruire")])

    def _shred(self):
        paths = [self.sh_list.item(i).text() for i in range(self.sh_list.count())]
        if not paths:
            info(self, "Destructeur", "Ajoutez d'abord des fichiers ou un dossier (vous pouvez aussi les glisser dans la liste)."); return
        names = "\n".join(f"• {p}" for p in paths[:6]) + (f"\n… et {len(paths) - 6} autre(s)" if len(paths) > 6 else "")
        if not confirm(self, "Destructeur", f"Détruire définitivement {len(paths)} élément(s), avec tout leur contenu ?\n\n{names}\n\n"
                       "Cette action est IRRÉVERSIBLE.", "Détruire", True):
            return
        self.sh_go.setEnabled(False)
        self._shw = TaskWorker(privacy.shred_all, paths, self.sh_pass.value())
        self._shw.progress.connect(self.sh_info.setText)
        self._shw.result.connect(self._shredded); self._shw.start()

    def _shredded(self, r):
        self.sh_go.setEnabled(True)
        if isinstance(r, Exception):
            info(self, "Destructeur", str(r)); return
        done, errors = r
        for i in reversed(range(self.sh_list.count())):         # ce qui reste sur le disque reste dans la liste
            if not Path(self.sh_list.item(i).text()).exists():
                self.sh_list.takeItem(i)
        self.sh_info.setText(f"{done} fichier(s) détruit(s)")
        self.app.log(f"Destructeur : {done} fichier(s) détruit(s)")
        if errors:
            info(self, "Destructeur", f"{len(errors)} fichier(s) n'ont pas pu être détruits :\n" + "\n".join(errors[:5]))
