"""Point d'entrée de Malryx.

  Malryx.exe                      ouvre l'application
  Malryx.exe --minimized          démarre dans la zone de notification (démarrage de Windows)
  Malryx.exe --scan <chemin>      analyse un fichier / dossier (menu contextuel de l'Explorateur)
  Malryx.exe --diagnostic         rapport de diagnostic sur le Bureau (raccourci « Malryx – Diagnostic »)
  Malryx.exe --selftest r.json    autotest complet (build GitHub) ; code de sortie 0 = OK
             [--require-clamav]   … et ClamAV doit démarrer et détecter le fichier de test EICAR
  Malryx.exe --uninstall-cleanup  supprime toutes les traces de Malryx sur le PC (lancé par le désinstallateur ;
             [--yes]              sans --yes, demande confirmation : à utiliser avec l'exe portable)
"""
import argparse
import os
import sys


def scan_paths(paths):
    """Chemins de --scan, complets. Clic droit sur un lecteur : Windows envoie « "C:\\" », dont la dernière barre protège le
    guillemet ; Malryx reçoit donc « C:" »."""
    return [os.path.abspath(p[:-1] + "\\" if p.endswith('"') else p) for p in paths] if paths else paths


def main():
    # 0. Désinstallation : avant le journal, qui recréerait le dossier de données que l'on vient de supprimer.
    if "--uninstall-cleanup" in sys.argv[1:]:
        from malryx import uninstall
        return uninstall.main(sys.argv[1:])

    if "--elevated" in sys.argv[1:]:        # action unique en administrateur, demandée par Malryx (voir malryx/elevate.py)
        from malryx import elevate
        return elevate.main(sys.argv[1:])

    # 1. Journal des erreurs AVANT tout le reste : même une dépendance manquante est enregistrée et expliquée.
    from malryx import crashlog
    crashlog.install()

    p = argparse.ArgumentParser(prog="Malryx")
    p.add_argument("--minimized", action="store_true")
    p.add_argument("--scan", nargs="*", default=None)
    p.add_argument("--diagnostic", nargs="?", const="", default=None)
    p.add_argument("--no-open", action="store_true")
    p.add_argument("--selftest", default=None)
    p.add_argument("--quick", action="store_true")
    p.add_argument("--seconds", type=int, default=180)
    p.add_argument("--require-clamav", action="store_true")
    args, _ = p.parse_known_args()
    args.scan = scan_paths(args.scan)
    if args.selftest:
        os.environ["MALRYX_SELFTEST"] = "1"

    if args.diagnostic is not None:
        from malryx import selftest
        return selftest.diagnostic(args.diagnostic or None, open_report=not args.no_open)

    try:
        if sys.platform == "win32":
            import ctypes
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Malryx.AntiMalware")
            except Exception:
                pass
        os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")

        from PySide6.QtWidgets import QApplication
        crashlog.install_qt_handler()
        app = QApplication(sys.argv)
        app.setApplicationName("Malryx")
        app.setQuitOnLastWindowClosed(False)

        from malryx.gui.theme import QSS
        app.setStyle("Fusion")
        app.setStyleSheet(QSS)

        from malryx.gui.workers import leave
        if args.selftest:
            from malryx import selftest
            return leave(selftest.run(app, args.selftest, quick=args.quick, seconds=args.seconds,
                                      require_clamav=args.require_clamav))

        from malryx.gui.main_window import MainWindow, send_to_running
        if send_to_running(args):
            return 0
        w = MainWindow(start_minimized=args.minimized, scan_paths=args.scan)
        app.aboutToQuit.connect(w.cleanup)
        return leave(app.exec())
    except SystemExit:
        raise
    except BaseException:
        crashlog.fatal(*sys.exc_info())
        return 1


if __name__ == "__main__":
    sys.exit(main())
