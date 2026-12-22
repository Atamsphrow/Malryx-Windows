# Malryx 3.0.3

## Corrections
- **Interrupteurs** : ils ne se déplacent plus au début de la ligne quand on clique dessus (toutes les pages).
- **Droits administrateur** : quand Windows refuse une suppression, Malryx fait afficher la demande d'autorisation de Windows, une seule fois par lot. Si vous refusez, rien n'est supprimé et la raison est affichée.
- **Faux positif** : Malryx ne signale plus son propre moteur ClamAV (`clamd`).
- **Tableaux** : la colonne « Élément » reste lisible, et les chemins trop longs sont coupés au milieu.
- **Stabilité** : passer rapidement d'une page à l'autre ne ferme plus l'application.

## Nouveautés
- Bouton **« Tout sélectionner »** sur les résultats : analyse, quarantaine, liste autorisée, nettoyage, doublons, gros fichiers, restes de désinstallation, confidentialité, mises à jour, mode veille, Android et « Analyser mon PC ».
- **Désinstallation complète** : réglages, quarantaine, signatures, fichiers-appâts, bloc du fichier hosts, démarrage automatique et pilote sont retirés, et les réglages de Windows modifiés par Malryx sont rétablis. S'il reste des fichiers en quarantaine, une confirmation est demandée avant.

## Fichiers
- `Malryx-Setup.exe` : installateur (recommandé).
- `Malryx.exe` : version portable, un seul fichier.
- `SHA256SUMS.txt` : empreintes des deux fichiers.

Windows peut afficher un avertissement SmartScreen : le certificat de signature est auto-signé.
