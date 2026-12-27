"""Page Performances : démarrage, mode veille des applications, mises à jour des logiciels, santé du système."""
import os
from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QHBoxLayout, QProgressBar, QSpinBox, QTabWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

from .. import cleaner, performance, winsys
from ..engine import MALWARE, SUSPECT
from .common import Page, btn, choose, fmt_date, info, offer_admin, pick
from .theme import C
from .widgets import Card, SelectAll, StatCard, Table, Toggle, icon_label, label
from .workers import FuncWorker, TaskWorker, busy

H = cleaner.human
IMPACT_COL = {"Élevé": C["bad"], "Moyen": C["warn"], "Faible": C["ok"], "Inconnu": C["muted"]}


class PerformancePage(Page):
    def __init__(self, app):
        super().__init__(app, "Performances", "Accélérez le démarrage et libérez la mémoire de votre PC")
        self.verdicts = {}          # programme -> résultat d'analyse, gardé quand la liste est actualisée
        self.tabs = QTabWidget()
        self.tabs.addTab(self._startup(), "Démarrage")
        self.tabs.addTab(self._sleep(), "Mode veille")
        self.tabs.addTab(self._updates(), "Logiciels")
        self.tabs.addTab(self._health(), "Santé du système")
        self.tabs.currentChanged.connect(self._tab)
        self.body.addWidget(self.tabs, 1)
        self.timer = QTimer(self); self.timer.timeout.connect(self._refresh_sleep)

    def _box(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 12, 0, 0); v.setSpacing(12)
        return w, v

    def _tab(self, i):
        if i == 0 and not self.st_table.rowCount():
            self._load_startup()
        elif i == 1:
            self._refresh_sleep(); self.timer.start(5000)
        elif i == 3:
            self._load_health()
        if i != 1:
            self.timer.stop()

    def on_show(self):
        self._tab(self.tabs.currentIndex())

    def hideEvent(self, e):
        self.timer.stop(); super().hideEvent(e)

    # ------------------------------------------------------------------ démarrage
    def _startup(self):
        w, v = self._box()
        stats = QHBoxLayout()
        self.s_boot = StatCard("zap", "Dernier démarrage", "—", C["accent"])
        self.s_up = StatCard("pulse", "Allumé depuis", "—", C["info"])
        self.s_cnt = StatCard("list", "Programmes au démarrage", "—", C["warn"])
        for x in (self.s_boot, self.s_up, self.s_cnt):
            stats.addWidget(x)
        v.addLayout(stats)
        top = QHBoxLayout()
        top.addWidget(label("Impact estimé d'après le processeur et la mémoire consommés depuis l'ouverture de session. "
                            "Désactivez ce que vous n'utilisez pas : le programme reste installé et peut être réactivé.", muted=True, wrap=True), 1)
        top.addWidget(btn("Actualiser", "refresh", slot=self._load_startup))
        self.st_scan = btn("Analyser", "search", slot=self._scan_startup)
        self.st_go = btn("  Activer / Désactiver", "zap", "Primary", slot=self._toggle_startup)
        top.addWidget(self.st_scan); top.addWidget(self.st_go)
        v.addLayout(top)
        self.st_table = Table(["Programme", "Impact", "État", "Source", "Commande", "Verdict"], stretch_col=4,
                              hint="Recherche des programmes qui se lancent avec Windows…")
        v.addWidget(self.st_table, 1)
        return w

    def _load_startup(self):
        if busy(getattr(self, "_sw", None), self._load_startup):
            return
        def work():
            items = performance.startup_impact(winsys.all_startup_items())
            return items, performance.boot_info()
        self._sw = FuncWorker(work); self._sw.result.connect(self._startup_loaded); self._sw.start()

    def _startup_loaded(self, r):
        self.st_table.hint.setText(f"Lecture impossible : {r}" if isinstance(r, Exception) else "Aucun programme ne se lance avec Windows.")
        if isinstance(r, Exception):
            return
        items, boot = r
        if boot["boot_ms"]:
            self.s_boot.set(f"{boot['boot_ms'][0]['Ms'] / 1000:.0f} s")
            self.s_boot.setToolTip("\n".join(f"{b['Date']} : {b['Ms'] / 1000:.0f} s" for b in boot["boot_ms"]))
        elif boot["last_boot"]:
            self.s_boot.set(fmt_date(boot["last_boot"]).replace("Aujourd'hui à ", ""))
        if boot["uptime_h"] is not None:
            self.s_up.set(f"{boot['uptime_h']:.0f} h" if boot["uptime_h"] < 48 else f"{boot['uptime_h'] / 24:.0f} j")
        self.s_cnt.set(str(sum(not i.get("disabled") for i in items)))
        order = {"Élevé": 0, "Moyen": 1, "Faible": 2, "Inconnu": 3}
        items = sorted(items, key=lambda x: order.get(x["impact"], 4))
        self.st_table.refill([([it["name"], it["impact"], "Désactivé" if it.get("disabled") else "Activé", it["source"], it["command"], ""], it)
                              for it in items], key=lambda it: (it["source"], it["name"]))
        for r, it in enumerate(items):
            self.st_table.item(r, 1).setForeground(QColor(IMPACT_COL.get(it["impact"], C["muted"])))
            if it.get("disabled"):
                self.st_table.item(r, 2).setForeground(QColor(C["muted"]))
        self._show_verdicts()

    def _show_verdicts(self):
        for r, it in self.st_table.all_data():
            if it.get("exe") in self.verdicts:
                self.st_table.set_verdict(r, 5, self.verdicts[it["exe"]])

    def _scan_startup(self):
        exes = {it["exe"] for _, it in self.st_table.all_data() if it.get("exe")}
        if not exes:
            return
        self.st_scan.setEnabled(False); self.st_scan.setText("Analyse…")
        self._ssw = FuncWorker(lambda: {e: self.app.engine.scan_file(e) if os.path.exists(e) else {"verdict": "INTROUVABLE"} for e in exes})
        self._ssw.result.connect(self._startup_scanned); self._ssw.start()

    def _startup_scanned(self, res):
        self.st_scan.setEnabled(True); self.st_scan.setText("Analyser")
        if isinstance(res, Exception):
            info(self, "Démarrage", str(res)); return
        self.verdicts.update(res)
        self._show_verdicts()
        bad = [r for r in res.values() if r["verdict"] == MALWARE]
        if bad:
            self.app.threats.add(bad)
            if choose(self, "Démarrage", f"{len(bad)} programme(s) malveillant(s) se lancent avec Windows.", ["Voir et traiter"], True) == 0:
                self.app.show_threats()
        else:
            sus = sum(r["verdict"] == SUSPECT for r in res.values())
            info(self, "Démarrage", f"{len(res)} programme(s) analysé(s) : aucune menace" + (f", {sus} à vérifier (voir la colonne Verdict)." if sus else "."))

    def _toggle_startup(self):
        sel = [it for _, it in self.st_table.selected_data()]
        if not sel:
            info(self, "Démarrage", "Sélectionnez d'abord un ou plusieurs programmes dans la liste (Ctrl + clic pour plusieurs)."); return
        self.st_go.setEnabled(False)

        def work():
            done, denied, errors = [], [], []
            for it in sel:
                enable = bool(it.get("disabled"))
                try:
                    if winsys.set_startup_item(it, enable):
                        done.append((it["name"], enable))
                except PermissionError:
                    denied.append(it["name"])
                except OSError as e:
                    errors.append(f"{it['name']} : {e}")
            return done, denied, errors
        self._stw = FuncWorker(work); self._stw.result.connect(self._startup_toggled); self._stw.start()

    def _startup_toggled(self, res):
        self.st_go.setEnabled(True)
        self._load_startup()
        if isinstance(res, Exception):
            info(self, "Démarrage", str(res)); return
        done, denied, errors = res
        for name, enable in done:
            self.app.log(f"Démarrage : {name} {'activé' if enable else 'désactivé'}")
        if errors:
            info(self, "Démarrage", "\n".join(errors[:6]))
        if denied:
            offer_admin(self, "Démarrage", "Ces éléments concernent tous les utilisateurs du PC et nécessitent les droits "
                        "administrateur :\n" + "\n".join(f"• {n}" for n in denied[:8]))

    # ------------------------------------------------------------------ mode veille
    def _sleep(self):
        w, v = self._box()
        c = Card(spacing=6)
        h = QHBoxLayout()
        h.addWidget(icon_label("pause", C["accent"], 24))
        tv = QVBoxLayout()
        t = label("Mode veille automatique"); t.setStyleSheet("font-weight:700;font-size:10.5pt")
        tv.addWidget(t)
        tv.addWidget(label("Les applications gourmandes inactives sont mises en pause : elles ne consomment plus de processeur. "
                           "Elles se réveillent instantanément quand vous cliquez sur leur fenêtre.", muted=True, wrap=True))
        h.addLayout(tv, 1)
        h.addWidget(label("après", muted=True))
        self.sl_min = QSpinBox(); self.sl_min.setRange(5, 240); self.sl_min.setValue(self.app.settings["sleep_minutes"]); self.sl_min.setSuffix(" min")
        self.sl_min.valueChanged.connect(lambda v: self.app.settings.__setitem__("sleep_minutes", v))
        h.addWidget(self.sl_min)
        self.sl_auto = Toggle(self.app.settings["sleep_auto"])
        self.sl_auto.toggled.connect(lambda v: self.app.settings.__setitem__("sleep_auto", v))
        h.addWidget(self.sl_auto)
        c.lay.addLayout(h)
        v.addWidget(c)
        hh = QHBoxLayout(); hh.setSpacing(16)
        a = Card()
        th = QHBoxLayout(); th.addWidget(label("Applications actives en arrière-plan", "Section")); th.addStretch()
        a.lay.addLayout(th)
        r = QHBoxLayout()
        a.lay.addLayout(r)
        self.sl_cand = Table(["Application", "Mémoire", "Processus"], stretch_col=0, hint="Recherche des applications…")
        th.addWidget(SelectAll(self.sl_cand))
        r.addWidget(btn("Ne jamais endormir", slot=self._whitelist))
        self.sl_never = btn("Exceptions…", slot=self._never); self.sl_never.hide()
        r.addWidget(self.sl_never)
        r.addWidget(btn("  Mettre en veille", "pause", "Primary", slot=self._sleep_sel))
        r.addStretch()
        a.lay.addWidget(self.sl_cand)
        hh.addWidget(a, 1)
        b = Card()
        th = QHBoxLayout(); th.addWidget(label("En veille", "Section")); th.addStretch()
        b.lay.addLayout(th)
        r = QHBoxLayout()
        b.lay.addLayout(r)
        self.sl_sleep = Table(["Application", "Mémoire", "Depuis"], stretch_col=0, hint="Aucune application en veille.")
        th.addWidget(SelectAll(self.sl_sleep))
        r.addWidget(btn("  Réveiller", "play", slot=self._wake_sel))
        r.addStretch()
        b.lay.addWidget(self.sl_sleep)
        hh.addWidget(b, 1)
        v.addLayout(hh, 1)
        return w

    def _refresh_sleep(self):
        if busy(getattr(self, "_slw", None), self._refresh_sleep):
            return
        n, sm = len(self.app.settings["sleep_whitelist"]), self.app.sleep_mgr
        self.sl_never.setText(f"Exceptions ({n})…"); self.sl_never.setVisible(n > 0)
        self._slw = FuncWorker(lambda: (sm.candidates(), sm.sleeping_apps()))
        self._slw.result.connect(self._sleep_loaded); self._slw.start()

    def _sleep_loaded(self, r):
        self.sl_cand.hint.setText(f"Lecture impossible : {r}" if isinstance(r, Exception) else
                                  "Aucune application gourmande en arrière-plan : rien à endormir.")
        if isinstance(r, Exception):
            return
        now = datetime.now().timestamp()
        self.sl_cand.refill([([a["name"], H(a["mem"]), len(a["pids"])], a) for a in r[0]], key=lambda a: a["exe"])
        self.sl_sleep.refill([([a["name"], H(a["mem"]), f"{max(0, int((now - a['since']) / 60))} min"], a) for a in r[1]],
                             key=lambda a: a["exe"])

    def _sleep_sel(self):
        sel = [a for _, a in self.sl_cand.selected_data()]
        if not sel:
            info(self, "Mode veille", "Cliquez d'abord sur une application de la liste."); return
        for a in sel:
            n = self.app.sleep_mgr.sleep_app(a)
            if n:
                self.app.log(f"Mode veille : {a['name']} ({n} processus)")
        self._refresh_sleep()

    def _wake_sel(self):
        for _, a in self.sl_sleep.selected_data():
            self.app.sleep_mgr.wake(name=a["name"])
        self._refresh_sleep()

    def _whitelist(self):
        names = [a["name"] for _, a in self.sl_cand.selected_data()]
        if names:
            self.app.settings["sleep_whitelist"] = list(dict.fromkeys(self.app.settings["sleep_whitelist"] + names))
            self._refresh_sleep()

    def _never(self):
        out = pick(self, "Mode veille", "Ces applications ne sont jamais endormies. Retirez celles qui peuvent l'être à nouveau.",
                   self.app.settings["sleep_whitelist"], "Retirer de la liste")
        if out:
            self.app.settings["sleep_whitelist"] = [x for x in self.app.settings["sleep_whitelist"] if x not in out]
            self._refresh_sleep()

    # ------------------------------------------------------------------ logiciels
    def _updates(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.u_info = label("Les logiciels obsolètes sont la porte d'entrée n°1 des malwares. Malryx utilise winget, "
                            "le gestionnaire officiel de Windows, pour les mettre à jour depuis leur source officielle.", muted=True, wrap=True)
        top.addWidget(self.u_info, 1)
        self.u_an = btn("Rechercher", "search", slot=self._upd_scan)
        self.u_go = btn("  Mettre à jour la sélection", "download", "Primary", slot=self._upd_go); self.u_go.setEnabled(False)
        v.addLayout(top)
        self.u_table = Table(["", "Logiciel", "Version installée", "Nouvelle version", "Priorité", "État"], stretch_col=1,
                             hint="Cliquez sur « Rechercher » pour trouver les logiciels à mettre à jour.")
        for b in (self.u_an, SelectAll(self.u_table), self.u_go):
            top.addWidget(b)
        self.u_table.setColumnWidth(0, 34)
        v.addWidget(self.u_table, 1)
        return w

    def _upd_scan(self):
        self.u_an.setEnabled(False); self.u_info.setText("Recherche des mises à jour (jusqu'à une minute)…")
        self.u_table.hint.setText("Recherche en cours…")
        self._uw = FuncWorker(performance.outdated_software); self._uw.result.connect(self._upd_list); self._uw.start()

    def _upd_list(self, apps):
        self.u_an.setEnabled(True)
        self.u_table.hint.setText("Tous vos logiciels sont à jour." if apps == [] else "")
        if apps is None:
            self.u_info.setText("winget est introuvable : installez « Programme d'installation d'application » depuis le Microsoft Store.")
            return
        if isinstance(apps, Exception):
            self.u_info.setText(str(apps)); return
        self.u_table.setRowCount(0)
        for a in apps:
            r = self.u_table.add_row(["", a["name"], a["version"], a["available"], a["priority"],
                                      "" if a["id"] else "À faire depuis le logiciel"], data=a)
            it = self.u_table.item(r, 0)
            if a["id"]:
                it.setFlags(it.flags() | Qt.ItemIsUserCheckable); it.setCheckState(Qt.Checked)
            if a["priority"] == "Sécurité":
                self.u_table.item(r, 4).setForeground(QColor(C["bad"]))
        crit = sum(a["priority"] == "Sécurité" for a in apps)
        self.u_info.setText(f"{len(apps)} mise(s) à jour disponible(s), dont {crit} importante(s) pour la sécurité." if apps
                            else "Tous vos logiciels sont à jour.")
        self.u_go.setEnabled(any(a["id"] for a in apps))

    def _upd_go(self):
        rows = [(r, d) for r, d in self.u_table.all_data() if d["id"] and self.u_table.item(r, 0).checkState() == Qt.Checked]
        if not rows:
            info(self, "Logiciels", "Cochez d'abord au moins un logiciel."); return
        self.u_go.setEnabled(False); self.u_an.setEnabled(False)

        def work(progress):
            out = []
            for r, a in rows:
                progress(f"Mise à jour de {a['name']} ({len(out) + 1}/{len(rows)})… Windows peut demander une autorisation.")
                out.append((r, *performance.update_software(a["id"])))
            return out
        self._uw2 = TaskWorker(work)
        self._uw2.progress.connect(self.u_info.setText)
        self._uw2.result.connect(self._upd_done); self._uw2.start()

    def _upd_done(self, res):
        self.u_go.setEnabled(True); self.u_an.setEnabled(True)
        if isinstance(res, Exception):
            self.u_info.setText(str(res)); return
        ok = 0
        for r, success, msg in res:
            it = QTableWidgetItem(("Redémarrage nécessaire" if "redémarrez" in msg else "À jour") if success else f"Échec : {msg[:60]}")
            it.setForeground(QColor(C["ok"] if success else C["bad"])); it.setToolTip(msg)
            self.u_table.setItem(r, 5, it); ok += success
            if success:
                self.u_table.item(r, 0).setCheckState(Qt.Unchecked)     # un second clic ne refait que ce qui a échoué
        self.u_info.setText(f"{ok}/{len(res)} logiciel(s) mis à jour.")
        self.app.log(f"Mises à jour des logiciels : {ok}/{len(res)}")

    # ------------------------------------------------------------------ santé
    def _health(self):
        w, v = self._box()
        top = QHBoxLayout()
        self.h_info = label("", muted=True, wrap=True); top.addWidget(self.h_info, 1)
        top.addWidget(btn("Actualiser", "refresh", slot=self._load_health))
        v.addLayout(top)
        stats = QHBoxLayout()
        self.h_cpu = StatCard("cpu", "Processeur", "—", C["accent"])
        self.h_ram = StatCard("zap", "Mémoire vive", "—", C["info"])
        self.h_up = StatCard("pulse", "Allumé depuis", "—", C["warn"])
        self.h_bat = StatCard("check", "Batterie", "—", C["ok"])
        for x in (self.h_cpu, self.h_ram, self.h_up, self.h_bat):
            stats.addWidget(x)
        v.addLayout(stats)
        hh = QHBoxLayout(); hh.setSpacing(16)
        dc = Card(); dc.lay.addWidget(label("Disques (état SMART)", "Section"))
        self.h_disks = Table(["Disque", "Type", "État", "Temp.", "Usure", "Heures"], stretch_col=0,
                             hint="Lecture des disques…")
        dc.lay.addWidget(self.h_disks)
        hh.addWidget(dc, 3)
        vc = Card(); vc.lay.addWidget(label("Espace", "Section"))
        self.h_vol = QVBoxLayout(); vc.lay.addLayout(self.h_vol); vc.lay.addStretch()
        hh.addWidget(vc, 2)
        v.addLayout(hh, 1)
        ac = Card(); ac.lay.addWidget(label("Alertes", "Section"))
        self.h_alerts = QVBoxLayout(); ac.lay.addLayout(self.h_alerts)
        v.addWidget(ac)
        return w

    def _load_health(self):
        if busy(getattr(self, "_hw", None), self._load_health):
            return
        self.h_info.setText("Lecture des capteurs…")
        self._hw = FuncWorker(performance.health); self._hw.result.connect(self._health_loaded); self._hw.start()

    def _clear(self, lay):
        while lay.count():
            it = lay.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
            elif it.layout():
                self._clear(it.layout())

    def _health_loaded(self, h):
        self.h_disks.hint.setText("Windows ne donne pas l'état des disques de ce PC." if winsys.IS_WIN else "Disponible sous Windows.")
        if isinstance(h, Exception):
            self.h_info.setText(str(h)); return
        self.h_info.setText("État SMART fourni par Windows (certaines valeurs nécessitent les droits administrateur).")
        if "cpu" in h:
            self.h_cpu.set(f"{h['cpu']:.0f} %")
        if "ram" in h:
            self.h_ram.set(f"{h['ram']['percent']:.0f} %"); self.h_ram.setToolTip(f"{H(h['ram']['used'])} / {H(h['ram']['total'])}")
        if "uptime_days" in h:
            self.h_up.set(f"{h['uptime_days']:.1f} j")
        self.h_bat.set(f"{h['battery']['percent']:.0f} %" + (" ⚡" if h["battery"]["plugged"] else "") if h.get("battery") else "Secteur")
        self.h_disks.setRowCount(0)
        for d in h["disks"]:
            r = self.h_disks.add_row([d.get("Name"), d.get("Media"), d["state"],
                                      f"{d['Temp']} °C" if d.get("Temp") else "—", f"{d['Wear']} %" if d.get("Wear") is not None else "—",
                                      d.get("Hours") or "—"], data=d)
            self.h_disks.item(r, 2).setForeground(QColor({"Bon": C["ok"], "Inconnu": C["muted"], "Défaillant": C["bad"]}.get(d["state"], C["warn"])))
        self._clear(self.h_vol)
        for vol in h["volumes"][:6]:
            row = QVBoxLayout(); row.setSpacing(2)
            row.addWidget(label(f"{vol['mount']}   {H(vol['free'])} libres sur {H(vol['total'])}"))
            bar = QProgressBar(); bar.setTextVisible(False); bar.setFixedHeight(8); bar.setValue(int(vol["percent"]))
            if vol["percent"] > 90:
                bar.setStyleSheet(f"QProgressBar::chunk{{background:{C['bad']};border-radius:4px}}")
            row.addWidget(bar)
            self.h_vol.addLayout(row)
        self._clear(self.h_alerts)
        if not h["alerts"]:
            r = QHBoxLayout(); r.addWidget(icon_label("check", C["ok"], 18)); r.addWidget(label("Aucune alerte : votre système est en bonne santé.")); r.addStretch()
            self.h_alerts.addLayout(r)
        for sev, msg in h["alerts"]:
            r = QHBoxLayout(); r.addWidget(icon_label("alert", C["bad"] if sev == "bad" else C["warn"], 18))
            r.addWidget(label(msg, wrap=True), 1)
            self.h_alerts.addLayout(r)
