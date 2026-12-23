# Malryx 3.0.4

## Corrections
- **Protection Web** : « Mettre à jour la liste » échouait avec « HTTP Error 410: Gone », et la protection ne pouvait pas s'activer. L'ancienne adresse de la liste a été retirée par abuse.ch. Malryx utilise maintenant la liste urlhaus-filter (données URLhaus), avec plusieurs adresses de secours.
- **Protection Web hors ligne** : la liste des sites malveillants est de nouveau livrée avec l'application.
- **Messages** : en cas d'échec, Malryx indique la cause et garde la liste actuelle. Si Windows demande les droits administrateur pour appliquer la liste, Malryx le dit.

## Fichiers
- `Malryx-Setup.exe` : installateur (recommandé).
- `Malryx.exe` : version portable, un seul fichier.
- `SHA256SUMS.txt` : empreintes des deux fichiers.

Windows peut afficher un avertissement SmartScreen : le certificat de signature est auto-signé.
