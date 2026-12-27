# Malryx 3.0.6

Tout le code a été relu et corrigé. Plus de 200 tests automatiques sont maintenant lancés sur un vrai Windows avant chaque compilation : si un seul échoue, rien n'est publié.

## Nouveautés
- **Analyse rapide** : le bouton porte maintenant ce nom partout (tableau de bord, page Analyse, zone de notification). Les fichiers déjà vérifiés et inchangés ne sont plus relus. Tout est relu après chaque mise à jour des signatures, et l'analyse complète relit toujours tout. Réglable dans Réglages → Moteurs de détection.
- **Menaces en attente** : une menace trouvée mais pas encore traitée reste signalée, même après un redémarrage. Le tableau de bord signale aussi les éléments suspects à vérifier.
- **Pause de la protection** : 15 minutes, 1 heure, jusqu'au prochain démarrage ou sans limite.
- **Nouvelle version** : Malryx prévient quand une nouvelle version est publiée. Rien n'est téléchargé sans vous.
- **Protection Web** : un site bloqué par erreur peut être débloqué. Windows pose une seule question, sans relancer Malryx en administrateur.
- **Quarantaine** : si le dossier d'origine n'existe plus, vous choisissez où remettre le fichier.
- **Doublons, gros fichiers, restes** : une recherche peut être arrêtée.
- **Destructeur** : glissez-déposez les fichiers depuis l'Explorateur.
- **Exceptions** du mode veille et des alertes webcam/micro : elles peuvent être retirées.
- **Petits écrans** : la fenêtre s'adapte à l'écran et les pages défilent. Plus de bouton hors de l'écran ni de texte coupé.

## Corrections

**Protection**
- Une commande ou un script piégé (le même mot répété des milliers de fois) figeait Malryx, protection comprise, jusqu'à deux minutes.
- Un virus pouvait passer inaperçu quand des milliers de fichiers arrivaient d'un coup, quand un fichier était rempli juste après sa création, ou quand son contenu était remplacé sans changer sa taille ni sa date.
- Les règles YARA pouvaient être ignorées quand le nom d'utilisateur Windows contient un accent, et les scripts enregistrés en UTF-16 étaient mal lus.
- N'importe quel dossier nommé « Malryx » échappait à la surveillance.
- Anti-ransomware : moins de fausses alertes (photos, archives, téléchargements, renommages). Les ransomwares qui ne chiffrent que le début des fichiers sont détectés, et un programme innocent suspendu par erreur est relancé.
- Mode veille : les applications endormies pouvaient rester figées ; celle que vous utilisez (et les onglets du navigateur) n'est plus jamais endormie.

**Analyses**
- L'écran restait bloqué sur « Analyse en cours… » si un seul fichier faisait échouer le moteur.
- « Analyser mon PC » affichait « Aucun problème » quand on l'arrêtait avant la fin.
- Plusieurs fichiers choisis dans l'Explorateur : une seule analyse pour tous, et plus aucune demande perdue. Le clic droit fonctionne aussi sur un disque entier.
- L'analyse planifiée ne passe plus devant vos fenêtres, et changer son heure ne la lance plus aussitôt.
- Le résultat d'une mise en quarantaine était perdu si une analyse planifiée démarrait au même moment.

**Quarantaine et nettoyage**
- Deux copies d'un même virus : la restauration n'en remettait qu'une.
- Une clé de quarantaine devenue illisible (mot de passe Windows réinitialisé) empêchait d'isoler tout nouveau virus.
- Doublons : un même fichier vu par deux chemins passait pour son propre doublon. Juste avant la suppression, Malryx vérifie maintenant qu'il en reste un exemplaire.
- Destructeur : un lien vers un autre dossier entraînait la destruction de ce dossier.
- « Tout corriger » ne vide plus ni la Corbeille ni l'ancien Windows.

**Téléphones Android**
- L'analyse du stockage ne trouvait jamais rien.
- Quand le câble était débranché pendant l'analyse, les applications restantes étaient déclarées saines sans avoir été lues.

**Mises à jour**
- Un gros fichier de signatures remis à plus tard (connexion limitée) n'était plus jamais téléchargé.
- Un pack de signatures exporté pouvait être refusé par l'autre PC.
- Logiciels : la mise à jour échouait toujours pour ceux dont le nom est très long.

**Fermeture**
- Fermer Malryx pendant qu'une page chargeait encore affichait « Erreur fatale de la bibliothèque graphique Qt ».
- Un fichier choisi dans l'Explorateur pendant que Malryx se fermait était oublié.

## Performances
- Analyse environ 60 % plus rapide sans ClamAV (mesuré sur 4 cœurs) ; avec ClamAV, un fichier est analysé par cœur et les autres programmes gardent la priorité.
- Au repos, presque deux fois moins de processeur, fenêtre ouverte ou réduite.
- Chaque fichier lu, même minuscule, réservait 200 Mo de mémoire : ce n'est plus le cas.

## Configuration requise
- Windows 10 (version 1809 ou plus récente) ou Windows 11, 64 bits.
- 4 Go de mémoire au minimum, 8 Go conseillés. Aucune carte graphique n'est nécessaire.

## Fichiers
- `Malryx-Setup.exe` : installateur (recommandé). Il remplace la version installée et conserve vos réglages, votre quarantaine et votre historique.
- `Malryx.exe` : version portable, un seul fichier.
- `SHA256SUMS.txt` : empreintes des deux fichiers.

Windows peut afficher un avertissement SmartScreen : le certificat de signature est auto-signé.
