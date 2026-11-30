# Benchmarks

cbom-scan 1.0.0, Python 3.12.15, Darwin arm64.
Durée d'analyse : médiane de 3 exécutions. La génération et la validation du CBOM sont mesurées à part.
Aucune configuration. Tous les CBOM ont passé la validation du schéma CycloneDX 1.6.

| Dépôt | Commit | .py | Certificats/clés | Analyse | CBOM | Alertes et actifs | Hors tests | Critiques | Élevées | PQC | À vérifier |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| [mpdavis/python-jose](https://github.com/mpdavis/python-jose/tree/018b310ddb8b50dcfd09a0c152117835a21dd656) | `018b310` | 38 | 0 | 0.18 s | 0.03 s | 118 | 16 | 0 | 0 | 7 | 53 |
| [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt/tree/0d231bfe088fc9af9a102ad04533daa50cbb2ac5) | `0d231bf` | 26 | 9 | 0.25 s | 0.02 s | 39 | 5 | 6 | 2 | 15 | 5 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko/tree/0e9ccb91e0f9a68f2587233d523ad7fe46e730fe) | `0e9ccb9` | 70 | 26 | 0.74 s | 0.04 s | 54 | 25 | 9 | 18 | 12 | 6 |
| [Legrandin/pycryptodome](https://github.com/Legrandin/pycryptodome/tree/3c046b5e791153851ec54bf4e197b815ee145211) | `3c046b5` | 264 | 246 | 2.80 s | 0.54 s | 1691 | 59 | 90 | 211 | 153 | 814 |

## Règles les plus fréquentes

- **python-jose** : RV004 (47), PQ002 (5), RV005 (4), PQ003 (2), RV006 (2)
- **pyjwt** : PQ002 (9), PQ003 (6), CR005 (5), RV004 (5), CR009 (1)
- **paramiko** : CR016 (18), CR005 (5), PQ003 (5), PQ001 (5), CR002 (3)
- **pycryptodome** : RV005 (626), RV002 (145), PQ003 (120), CR016 (117), CR013 (49)

## Lecture

Un grand nombre d'alertes ne veut pas dire que ces projets sont vulnérables : ce sont des
bibliothèques de cryptographie, qui implémentent et testent volontairement des algorithmes anciens.
La colonne « Hors tests » écarte les chemins contenant « test ».

Ces mesures ne donnent **ni précision ni rappel** : voir `REVIEW.md`.
