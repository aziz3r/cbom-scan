# Sécurité

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique**. Utilisez le signalement privé de GitHub
(onglet *Security* → *Report a vulnerability*) du dépôt `aziz3r/cbom-scan`.

Précisez la version, l'entrée qui pose problème (un fichier analysé, une requête à
l'interface locale…) et l'effet constaté.

## Ce qui est considéré comme une vulnérabilité

- du code du projet analysé tourne sur la machine sans `--no-sandbox`, ou tourne
  malgré `--static-only` ;
- des tests lancés dans le conteneur atteignent le réseau ou un fichier de la machine ;
- une observation à l'exécution fait disparaître une alerte bloquante ;
- le contenu d'une clé privée apparaît dans une sortie ;
- l'interface locale lit un fichier hors du dossier choisi, ou répond à un autre site web ;
- une entrée (nom de fichier, contenu) injecte du contenu actif dans un rapport ;
- une Pull Request peut modifier la référence ou la configuration utilisées pour
  la juger.

## Ce qui n'en est pas une

Une cryptographie non détectée est un défaut de **rappel**, pas une faille : voir le
[modèle de menace](docs/threat-model.md), qui liste les limites connues.

Les mesures de protection existantes sont décrites dans ce même document et testées
dans `tests/`.
