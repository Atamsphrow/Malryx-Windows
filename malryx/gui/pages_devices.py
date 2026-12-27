"""Page Appareils : téléphones Android (ADB) et clés USB."""
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QCheckBox, QGridLayout, QHBoxLayout, QListWidget, QListWidgetItem, QProgressBar, QSizePolicy, QStackedWidget,
                               QVBoxLayout, QWidget)

from .. import history, winsys
from ..engine import MALWARE, SUSPECT
from .common import DetailDialog, Page, btn, confirm, info
from .theme import C, icon
from .widgets import Card, EmptyState, Hint, SelectAll, Table, label
from .pages_scan import duration
from .workers import AndroidScanWorker, FuncWorker, TaskWorker

HELP = ("1. Sur le téléphone : Paramètres → À propos du téléphone → touchez 7 fois « Numéro de build ».\n"
        "2. Paramètres → Options pour les développeurs → activez « Débogage USB ».\n"
        "3. Branchez le câble USB et acceptez « Autoriser le débogage USB » sur le téléphone.")


class DevicesPage(Page):
    def __init__(self, app):
        super().__init__(app, "Appareils", "Analysez les téléphones Android et les clés USB connectés à ce PC")
        self.worker = None
        self.current = None
        self.devs, self.results, self.infos = [], [], {}
        self.head_actions.addWidget(btn("Actualiser", "refresh", slot=lambda: self.refresh_devices(True)))

        h = QHBoxLayout(); h.setSpacing(16)
        left = Card(); left.setFixedWidth(290)
        left.lay.addWidget(label("Téléphones Android", "Section"))
        self.phones = QListWidget(); self.phones.setMinimumHeight(150); self.no_phone = Hint(self.phones, "Recherche…")
        self.phones.currentRowChanged.connect(self._select_phone)
        left.lay.addWidget(self.phones)
        left.lay.addWidget(label("Clés USB et disques amovibles", "Section"))
        self.usb = QListWidget(); self.usb.setMinimumHeight(110); self.no_usb = Hint(self.usb, "Recherche…")
        self.usb.setSelectionMode(QListWidget.ExtendedSelection)
        left.lay.addWidget(self.usb)
        left.lay.addWidget(btn("Analyser la clé sélectionnée", "search", slot=self._scan_usb))
        h.addWidget(left)

        self.right = QStackedWidget()
        self.right.addWidget(EmptyState("phone", "Aucun téléphone sélectionné",
                                        "Branchez un téléphone Android avec le débogage USB activé.\n\n" + HELP))
        self.right.addWidget(self._detail())
        h.addWidget(self.right, 1)
        self.body.addLayout(h, 1)
        self.timer = QTimer(self); self.timer.timeout.connect(self.refresh_devices)

    def _detail(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(16)
        info_c = Card()
        top = QHBoxLayout()
        self.d_title = label("", "Section", wrap=True); self.d_title.setStyleSheet("font-size:15pt;font-weight:700")
        top.addWidget(self.d_title, 1)
        self.a_scan = btn("  Analyser le téléphone", "search", "Primary", slot=self._scan_phone)
        self.a_stop = btn("Arrêter", "stop", "Danger", slot=self._stop)
        self.a_stop.hide()
        top.addWidget(self.a_stop); top.addWidget(self.a_scan)
        info_c.lay.addLayout(top)
        g = QGridLayout(); g.setHorizontalSpacing(16)
        self.d_fields = {}
        for i, (k, t) in enumerate((("fabricant", "Fabricant"), ("android", "Version d'Android"), ("correctif", "Correctif de sécurité"),
                                    ("root", "Accès root"), ("sources_inconnues", "Sources inconnues"), ("serial", "N° de série"))):
            g.addWidget(label(t, muted=True), (i // 3) * 2, i % 3)
            lab = label("—"); self.d_fields[k] = lab
            lab.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)       # n° de série très long en Wi-Fi : n'élargit pas la page
            g.addWidget(lab, (i // 3) * 2 + 1, i % 3); g.setColumnStretch(i % 3, 1)
        info_c.lay.addLayout(g)
        self.o_sys = QCheckBox("Inclure les applications système")
        self.o_sto = QCheckBox("Analyser aussi le stockage (Download, Documents)"); self.o_sto.setChecked(True)
        info_c.lay.addWidget(self.o_sys); info_c.lay.addWidget(self.o_sto)
        self.p_bar = QProgressBar(); self.p_bar.setTextVisible(False); self.p_bar.setFixedHeight(10); self.p_bar.hide()
        self.p_lab = label("", muted=True, wrap=True)
        info_c.lay.addWidget(self.p_bar); info_c.lay.addWidget(self.p_lab)
        v.addWidget(info_c)

        res = Card()
        h = QHBoxLayout(); self.r_title = label("Applications", "Section"); h.addWidget(self.r_title); h.addStretch()
        self.only_risk = QCheckBox("Afficher uniquement les risques"); self.only_risk.setChecked(True)
        self.only_risk.toggled.connect(self._filter)
        h.addWidget(self.only_risk)
        res.lay.addLayout(h)
        h = QHBoxLayout(); h.addStretch()
        res.lay.addLayout(h)
        self.table = Table(["Application", "Verdict", "Score", "Raisons"], stretch_col=3)
        # proposé uniquement quand la liste est filtrée sur les risques : on ne sélectionne pas tout le téléphone par erreur
        self.sel_all = SelectAll(self.table); self.only_risk.toggled.connect(self.sel_all.setVisible)
        h.addWidget(self.sel_all)
        self.un_btn = btn("Désinstaller", "trash", "Danger", slot=self._uninstall)
        h.addWidget(self.un_btn)
        self.table.cellDoubleClicked.connect(self._details)
        res.lay.addWidget(self.table)
        v.addWidget(res, 1)
        return w

    def on_show(self):
        self.refresh_devices()
        self.timer.start(6000)

    def hideEvent(self, e):
        self.timer.stop()
        super().hideEvent(e)

    def refresh_devices(self, full=False):
        """Liste des appareils. Les informations d'un téléphone ne sont demandées qu'à son branchement (ou par « Actualiser »)."""
        if getattr(self, "_rw", None) and self._rw.isRunning():
            return
        if full is True:
            self.infos = {}
        adb, infos = self.app.adb, self.infos

        def work():
            devs = []
            if adb and winsys.adb_plugged() is not False:       # aucun téléphone branché : adb n'est même pas lancé
                for d in adb.devices():
                    if d["state"] == "device":
                        if d["serial"] not in infos:
                            infos[d["serial"]] = adb.device_info(d["serial"])
                        d.update(infos[d["serial"]])
                    devs.append(d)
            for gone in infos.keys() - {d["serial"] for d in devs}:
                del infos[gone]
            return devs, winsys.removable_drives()
        self._rw = FuncWorker(work)
        self._rw.result.connect(self._devices_loaded)
        self._rw.start()

    def _devices_loaded(self, r):
        if isinstance(r, Exception):
            return
        devs, drives = r
        self.app.android_devices, self.app.usb_drives = devs, drives
        row = self.phones.currentRow()
        cur = self.devs[row]["serial"] if 0 <= row < len(self.devs) else None       # même un téléphone pas encore autorisé
        rows = []
        for d in devs:
            if d["state"] == "device":
                rows.append(("phone", C["ok"], f"{d.get('fabricant', '').capitalize()} {d.get('modele', d['model'])}\nAndroid {d.get('android', '?')}"))
            else:
                rows.append(("phone", C["warn"], f"{d['serial']}\n" + ("Autorisez le débogage sur le téléphone" if d["state"] == "unauthorized"
                                                                       else "Ne répond pas : rebranchez le câble")))
        self.devs = devs
        self.no_phone.setText("Aucun téléphone branché." if self.app.adb else "L'outil Android (adb) est absent.")
        self.no_usb.setText("Aucune clé USB branchée.")
        self._fill(self.phones, rows)
        idx = next((i for i, d in enumerate(devs) if d["serial"] == cur), 0 if devs else -1)
        self.phones.setCurrentRow(idx)
        if idx == -1:
            self.right.setCurrentIndex(0); self.current = None
        else:
            self._select_phone(idx)
        self._fill(self.usb, [("usb", C["accent"], str(d)) for d in drives])

    @staticmethod
    def _fill(box, rows):
        """Ne touche à la liste que si elle a changé : la sélection de l'utilisateur n'est plus perdue toutes les 6 secondes."""
        if [box.item(i).text() for i in range(box.count())] == [t for _, _, t in rows]:
            return
        box.blockSignals(True); box.clear()
        for ic, col, text in rows:
            box.addItem(QListWidgetItem(icon(ic, col, 20), text))
        box.blockSignals(False)

    def _select_phone(self, i):
        if i < 0 or i >= len(getattr(self, "devs", [])):
            return
        d = self.devs[i]
        if d["state"] != "device":
            self.right.setCurrentIndex(0)
            return
        changed = not self.current or self.current["serial"] != d["serial"]
        self.current = d
        self.right.setCurrentIndex(1)
        self.d_title.setText(f"{d.get('fabricant', '').capitalize()} {d.get('modele', d['model'])}")
        for k, lab in self.d_fields.items():
            v = d.get(k, "—")
            if k == "root":
                lab.setText("Oui (risque élevé)" if v else "Non"); lab.setStyleSheet(f"color:{C['bad'] if v else C['ok']}")
            elif k == "sources_inconnues":
                lab.setText("Autorisées" if v else "Bloquées"); lab.setStyleSheet(f"color:{C['warn'] if v else C['ok']}")
            else:
                lab.setText(str(v)); lab.setToolTip(str(v))
        if changed and not (self.worker and self.worker.isRunning()):
            self._clear()

    def _clear(self):
        self.results = []
        self.table.setRowCount(0)
        self.r_title.setText("Applications"); self.p_lab.setText("")
        self.table.hint.setText("Cliquez sur « Analyser le téléphone » pour vérifier ses applications.")

    def _stop(self):
        if self.worker:
            self.worker.cancel()
            self.a_stop.setEnabled(False)
            self.p_lab.setText("Arrêt après l'application en cours…")

    def _scan_phone(self):
        if not self.current or self.worker and self.worker.isRunning():
            return
        self._clear()
        self.table.hint.setText("Analyse en cours…")
        self.scanned = dict(self.current)       # le téléphone affiché peut changer pendant l'analyse
        self.a_scan.hide(); self.a_stop.setEnabled(True); self.a_stop.show(); self.p_bar.show(); self.p_bar.setRange(0, 0)
        self.worker = AndroidScanWorker(self.app.adb, self.app.engine, self.current["serial"],
                                        self.o_sys.isChecked(), self.o_sto.isChecked())
        self.worker.progress.connect(self._progress)
        self.worker.found.connect(self._found)
        self.worker.done.connect(self._done)
        self.worker.start()

    def _progress(self, i, n, cur):
        if n:
            self.p_bar.setRange(0, n); self.p_bar.setValue(i)
        if self.a_stop.isEnabled():
            self.p_lab.setText(f"{i}/{n} · {cur}" if n else cur)

    def _found(self, r):
        self.results.append(r)
        if r["verdict"] in (MALWARE, SUSPECT):
            history.add(f"Android ({self.scanned.get('modele', '')})", r, "détecté")
        self._add(r)

    def _add(self, r):
        if self.only_risk.isChecked() and r["verdict"] not in (MALWARE, SUSPECT):
            return
        reasons = "; ".join(x for x in r["reasons"] if not x.startswith("ignoré"))
        self.table.add_row([r.get("package", r["path"]), r["verdict"], r["score"], reasons], data=r, verdict_col=1)

    def _filter(self):
        self.table.setRowCount(0)
        order = {MALWARE: 0, SUSPECT: 1}
        for r in sorted(self.results, key=lambda x: (order.get(x["verdict"], 2), -x["score"])):
            self._add(r)

    def _done(self, s):
        self.a_scan.show(); self.a_stop.hide(); self.p_bar.hide()
        self._filter()
        self.table.hint.setText("" if s.get("error") or s["cancelled"] else "Aucune application à risque.")
        if s.get("error"):
            self.p_lab.setText(f"Analyse interrompue après {len(self.results)} élément(s) : {s['error']}.")
            return
        self.p_lab.setText(("Analyse arrêtée · " if s["cancelled"] else "") + f"{s['count']} éléments analysés en {duration(s['seconds'])} · "
                           f"{s['malware']} malveillant(s) · {s['suspect']} suspect(s)" +
                           (f" · {len(s['failed'])} illisible(s) : {', '.join(s['failed'][:3])}" if s["failed"] else ""))
        self.r_title.setText(f"Applications ({s['count']})")
        if s["malware"]:
            self.app.notify("Menaces sur le téléphone", f"{s['malware']} élément(s) malveillant(s) détecté(s)", True, page="devices")

    def _uninstall(self):
        sel = [d for _, d in self.table.selected_data() if d.get("package") and not d["package"].startswith("📁")]
        if not sel:
            info(self, "Désinstaller", "Sélectionnez une ou plusieurs applications dans la liste.\n"
                 "Les fichiers du stockage (📁) sont à supprimer depuis le téléphone.")
            return
        names = "\n".join("• " + d["package"] for d in sel[:12]) + (f"\n… et {len(sel) - 12} autre(s)" if len(sel) > 12 else "")
        if not confirm(self, "Désinstaller", f"Désinstaller ces applications du téléphone ?\n\n{names}", "Désinstaller", True):
            return
        self.un_btn.setEnabled(False)

        def work(progress):
            out = []
            for d in sel:
                progress(f"Désinstallation de {d['package']}…")
                try:
                    out.append((d, *self.app.adb.uninstall(d["device"], d["package"])))
                except Exception as e:
                    out.append((d, False, str(e)))
            return out
        self._unw = TaskWorker(work)
        self._unw.progress.connect(self.p_lab.setText)
        self._unw.result.connect(self._uninstalled); self._unw.start()

    def _uninstalled(self, res):
        self.un_btn.setEnabled(True)
        if isinstance(res, Exception):
            info(self, "Désinstaller", str(res)); return
        gone = {d["package"] for d, ok, _ in res if ok}
        for d, ok, out in res:
            history.add("Android", d, "désinstallé" if ok else f"non désinstallé ({out})")
            self.app.log(f"Android : désinstallation de {d['package']} → {out}")
        self.results = [r for r in self.results if r["package"] not in gone]
        self._filter()
        failed = [f"• {d['package']} : {out}" for d, ok, out in res if not ok]
        self.p_lab.setText(f"{len(gone)} application(s) désinstallée(s).")
        if failed:
            info(self, "Désinstaller", f"{len(failed)} application(s) non désinstallée(s) :\n" + "\n".join(failed[:6]) +
                 "\n\nSi l'application est « administrateur de l'appareil », retirez-lui d'abord ce droit : Paramètres → Sécurité → "
                 "Administrateurs de l'appareil.")

    def _details(self, row, _):
        r = self.table.item(row, 0).data(Qt.UserRole)
        d = DetailDialog(self, r, [] if r["package"].startswith("📁") else [("Désinstaller", "u", "Danger")])
        if d.exec() and d.choice == "u":
            self.table.selectRow(row)
            self._uninstall()

    def _scan_usb(self):
        drives = [str(d) for d in self.app.usb_drives]
        sel = [i.text() for i in self.usb.selectedItems() if i.text() in drives]
        if sel or drives:
            self.app.start_scan("personnalisée", sel or drives)
        else:
            info(self, "USB", "Aucune clé USB détectée.")
