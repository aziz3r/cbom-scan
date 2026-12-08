# Benchmarks

cbom-scan 1.3.0, Python 3.12.15, Darwin arm64.
Durée d'analyse : médiane de 3 exécutions. La génération et la validation du CBOM sont mesurées à part.
Aucune configuration. Tous les CBOM ont passé la validation du schéma CycloneDX 1.6.

| Dépôt | Commit | .py | Certificats/clés | Analyse | CBOM | Alertes et actifs | Hors tests | Critiques | Élevées | PQC | À vérifier |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| [mpdavis/python-jose](https://github.com/mpdavis/python-jose/tree/018b310ddb8b50dcfd09a0c152117835a21dd656) | `018b310` | 38 | 0 | 0.24 s | 0.03 s | 126 | 16 | 0 | 8 | 7 | 53 |
| [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt/tree/0d231bfe088fc9af9a102ad04533daa50cbb2ac5) | `0d231bf` | 26 | 9 | 0.38 s | 0.04 s | 205 | 11 | 13 | 12 | 22 | 7 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko/tree/0e9ccb91e0f9a68f2587233d523ad7fe46e730fe) | `0e9ccb9` | 70 | 26 | 0.96 s | 0.05 s | 67 | 29 | 6 | 22 | 15 | 6 |
| [Legrandin/pycryptodome](https://github.com/Legrandin/pycryptodome/tree/3c046b5e791153851ec54bf4e197b815ee145211) | `3c046b5` | 264 | 246 | 4.66 s | 0.87 s | 1830 | 59 | 113 | 316 | 154 | 814 |
| [pyca/cryptography](https://github.com/pyca/cryptography/tree/36b661e480cf01bca924e329a7701cd7f4773c16) | `36b661e` | 245 | 1338 | 4.30 s | 7.48 s | 2988 | 775 | 196 | 736 | 786 | 133 |
| [pyca/pyopenssl](https://github.com/pyca/pyopenssl/tree/edd41a01e7853958afe578df97198400fc13c80f) | `edd41a0` | 18 | 0 | 0.43 s | 0.02 s | 36 | 0 | 9 | 5 | 14 | 2 |
| [pallets/flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) | `49943b5` | 83 | 0 | 0.63 s | 0.01 s | 1 | 1 | 1 | 0 | 0 | 0 |
| [django/django](https://github.com/django/django/tree/6627fe5101667a292bc47f62f37edc49eb593207) | `6627fe5` | 2943 | 0 | 22.45 s | 0.02 s | 28 | 19 | 8 | 0 | 0 | 4 |

## Règles les plus fréquentes

- **python-jose** : RV004 (47), CR016 (8), PQ002 (5), RV005 (4), PQ003 (2)
- **pyjwt** : PQ002 (16), CR016 (11), CR009 (8), RV004 (7), PQ003 (6)
- **paramiko** : CR016 (22), PQ001 (8), RV008 (6), CR005 (5), PQ003 (5)
- **pycryptodome** : RV005 (626), CR016 (237), RV002 (145), PQ003 (121), RV004 (43)
- **cryptography** : CR016 (566), PQ002 (545), PQ003 (147), CR014 (97), CR002 (94)
- **pyopenssl** : PQ003 (14), CR005 (7), CR016 (5), CR007 (2), RV004 (2)
- **flask** : CR002 (1)
- **django** : IN001 (11), CR002 (6), RV004 (4), CR010 (1), CR001 (1)

## Lecture

Un grand nombre d'alertes ne veut pas dire qu'un projet est vulnérable : python-jose, PyJWT, Paramiko,
PyCryptodome, cryptography et pyOpenSSL sont des bibliothèques de cryptographie qui implémentent et testent
volontairement des algorithmes anciens, avec des clés d'essai dans leurs dépôts. Flask et Django sont des
projets applicatifs : leurs quelques alertes sont plus représentatives d'un usage courant.
La colonne « Hors tests » écarte les chemins contenant « test ».

Ces mesures décrivent la vitesse et le volume, **pas la qualité** : voir `REVIEW.md` pour la précision et le rappel.
