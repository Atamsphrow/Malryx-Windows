# Malryx 3.0.5

## Corrections
- **Anciens Windows** : l'installateur refuse maintenant les versions trop anciennes (Windows 7, 8, 8.1 et Windows 10 avant la version 1809) avec un message clair. Avant, il pouvait installer Malryx alors que l'application ne pouvait pas démarrer.
- **Windows 10** : la version de Qt (interface) est limitée à la 6.12, la dernière compatible avec Windows 10. Les prochaines versions de Malryx continueront donc d'y fonctionner.

## Configuration requise
- Windows 10 (version 1809 ou plus récente) ou Windows 11, 64 bits.
- 4 Go de mémoire au minimum, 8 Go conseillés. Aucune carte graphique n'est nécessaire.

## Fichiers
- `Malryx-Setup.exe` : installateur (recommandé).
- `Malryx.exe` : version portable, un seul fichier.
- `SHA256SUMS.txt` : empreintes des deux fichiers.

Windows peut afficher un avertissement SmartScreen : le certificat de signature est auto-signé.
