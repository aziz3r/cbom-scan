# Benchmarks

cbom-scan 1.1.0, Python 3.12.15, Darwin arm64.
Durée d'analyse : médiane de 3 exécutions. La génération et la validation du CBOM sont mesurées à part.
Aucune configuration. Tous les CBOM ont passé la validation du schéma CycloneDX 1.6.

| Dépôt | Commit | .py | Certificats/clés | Analyse | CBOM | Alertes et actifs | Hors tests | Critiques | Élevées | PQC | À vérifier |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| [mpdavis/python-jose](https://github.com/mpdavis/python-jose/tree/018b310ddb8b50dcfd09a0c152117835a21dd656) | `018b310` | 38 | 0 | 0.18 s | 0.02 s | 118 | 16 | 0 | 0 | 7 | 53 |
| [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt/tree/0d231bfe088fc9af9a102ad04533daa50cbb2ac5) | `0d231bf` | 26 | 9 | 0.27 s | 0.02 s | 41 | 7 | 6 | 2 | 17 | 5 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko/tree/0e9ccb91e0f9a68f2587233d523ad7fe46e730fe) | `0e9ccb9` | 70 | 26 | 0.69 s | 0.04 s | 57 | 28 | 6 | 18 | 15 | 6 |
| [Legrandin/pycryptodome](https://github.com/Legrandin/pycryptodome/tree/3c046b5e791153851ec54bf4e197b815ee145211) | `3c046b5` | 264 | 246 | 2.79 s | 0.55 s | 1697 | 59 | 90 | 207 | 153 | 814 |
| [pyca/cryptography](https://github.com/pyca/cryptography/tree/36b661e480cf01bca924e329a7701cd7f4773c16) | `36b661e` | 245 | 1338 | 3.59 s | 7.34 s | 2968 | 760 | 196 | 721 | 781 | 133 |
| [pyca/pyopenssl](https://github.com/pyca/pyopenssl/tree/edd41a01e7853958afe578df97198400fc13c80f) | `edd41a0` | 18 | 0 | 0.26 s | 0.01 s | 31 | 0 | 9 | 0 | 14 | 2 |
| [pallets/flask](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) | `49943b5` | 83 | 0 | 0.41 s | 0.00 s | 1 | 1 | 1 | 0 | 0 | 0 |
| [django/django](https://github.com/django/django/tree/6627fe5101667a292bc47f62f37edc49eb593207) | `6627fe5` | 2943 | 0 | 15.55 s | 0.02 s | 28 | 19 | 8 | 0 | 0 | 4 |

## Règles les plus fréquentes

- **python-jose** : RV004 (47), PQ002 (5), RV005 (4), PQ003 (2), RV006 (2)
- **pyjwt** : PQ002 (11), PQ003 (6), CR005 (5), RV004 (5), CR009 (1)
- **paramiko** : CR016 (18), PQ001 (8), CR005 (5), PQ003 (5), RV002 (3)
- **pycryptodome** : RV005 (626), RV002 (145), PQ003 (120), CR016 (117), CR013 (49)
- **cryptography** : CR016 (551), PQ002 (545), PQ003 (147), CR014 (97), CR002 (94)
- **pyopenssl** : PQ003 (14), CR005 (7), CR007 (2), RV004 (2)
- **flask** : CR002 (1)
- **django** : IN001 (11), CR002 (6), RV004 (4), CR010 (1), CR001 (1)

## Lecture

Un grand nombre d'alertes ne veut pas dire qu'un projet est vulnérable : python-jose, PyJWT, Paramiko,
PyCryptodome, cryptography et pyOpenSSL sont des bibliothèques de cryptographie qui implémentent et testent
volontairement des algorithmes anciens, avec des clés d'essai dans leurs dépôts. Flask et Django sont des
projets applicatifs : leurs quelques alertes sont plus représentatives d'un usage courant.
La colonne « Hors tests » écarte les chemins contenant « test ».

Ces mesures décrivent la vitesse et le volume, **pas la qualité** : voir `REVIEW.md` pour la précision et le rappel.
