# Évaluation de la qualité

Ce document dit **ce qui a été mesuré, comment, et ce qui ne l'a pas été**. Les
chiffres viennent des exécutions de la version 1.1.0 ; les commandes pour les
refaire sont indiquées.

Ni le corpus ni la relecture n'ont été produits par une personne indépendante de
l'auteur de l'outil. Ils servent à repérer des erreurs, pas à certifier une qualité.

## 1. Corpus annoté (non-régression)

```bash
python benchmarks/evaluate_corpus.py
```

| Périmètre | Détections attendues | Précision | Rappel |
|---|--:|--:|--:|
| Hors cas difficiles | 40 | 100 % | 100 % |
| Corpus complet | 47 | 100 % | 85,1 % |

Le corpus et le détecteur ont le même auteur : **ces chiffres sont optimistes** et
servent à détecter les régressions. Les 7 détections manquées
(`corpus/06_hard_cases.py`) sont des limites connues : `getattr`, `importlib`,
`__import__`, `exec`, fonction rangée dans un dictionnaire, un attribut d'instance
ou passée en paramètre.

## 2. Rappel sur du code réel, contre un détecteur de référence indépendant

```bash
python benchmarks/oracle_recall.py --repos <dossier> --misses 60
```

Le détecteur de référence n'utilise ni Tree-sitter ni une ligne de cbom-scan : il
passe par `tokenize` (bibliothèque standard), retire commentaires et chaînes, puis
cherche des motifs d'appels cryptographiques sur chaque ligne logique. Un appel est
« retrouvé » si cbom-scan a signalé un actif dans la même ligne logique.

Huit dépôts aux commits figés (voir `run_benchmarks.py`) : python-jose, PyJWT,
Paramiko, PyCryptodome, cryptography, pyOpenSSL, Flask et Django.

| Dépôt | Références | Retrouvées | Rappel brut |
|---|--:|--:|--:|
| python-jose | 113 | 112 | 99,1 % |
| PyJWT | 174 | 23 | 13,2 % |
| Paramiko | 22 | 22 | 100 % |
| PyCryptodome | 1 425 | 1 408 | 98,8 % |
| cryptography | 1 365 | 1 341 | 98,2 % |
| pyOpenSSL | 15 | 11 | 73,3 % |
| Flask | 1 | 1 | 100 % |
| Django | 12 | 12 | 100 % |
| **Total** | **3 127** | **2 930** | **93,7 %** |

Par catégorie : hachage 98,6 %, chiffrement 99,7 %, clé publique 96,0 %,
dérivation et MAC 99,3 %, jeton 43,5 %, TLS et aléa 20,0 % (5 références seulement).

### Les 197 appels manqués, classés à la main

| Cause | Nombre | Nature |
|---|--:|---|
| `jwt` est une *instance* `PyJWT()` (fixture de test) | 149 | **vraie limite** : le type des objets n'est pas suivi |
| Import relatif dans la bibliothèque elle-même (`from .SHA256 import …`) | 14 | limite, sans effet sur un projet qui *utilise* la bibliothèque |
| Bruit du détecteur de référence (enregistrement de classe, constante, import, `rust_openssl`, variable nommée `jwt`, `pytest.raises`) | 27 | pas un manqué |
| `DSA.generate(1024)` : import fait dans une autre méthode | 3 | vraie limite (dynamique) |
| `alg = algorithms.AES(key)` : signalé plus loin, au `Cipher(…)` qui le consomme | 4 | trouvé, mais sur une autre ligne |

Après retrait du bruit et prise en compte des 4 cas signalés plus loin : **94,6 %**
(2 934 sur 3 100). **Hors le motif « instance PyJWT » : 99,4 %.** Ces deux
derniers chiffres reposent sur ma classification, non sur une mesure automatique.

Avant de lancer cette mesure, 5 lacunes réelles ont été trouvées et comblées
(`ciphers.base.Cipher`, SM4/SEED, `HMAC.HMAC` et `HKDF` de PyCryptodome,
`dsa.generate_parameters`, constantes TLS importées directement) ; le rappel brut
est passé de 93,3 % à 93,7 % grâce à elles.

## 3. Relecture manuelle de la précision

60 alertes issues du code, tirées au hasard (graine 11) parmi 3 576, sur les huit
dépôts. L'échantillon est dominé par les tests de cryptography et de PyCryptodome.

- **Algorithme annoncé : exact dans les 60 cas** (relu sur la ligne signalée).
- **Gravité contestable : 4 cas sur 60 (6,7 %)**, avant correction :
  - 3 × `SHA-1` dans `add_certificate(…, hashes.SHA1())` : c'est l'identifiant `CertID`
    d'OCSP (RFC 6960), non une protection. Désormais classé `RV007` (moyenne,
    non bloquante).
  - 1 × `HOTP(…, SHA1())` : SHA-1 sert dans un HMAC, que la faiblesse aux collisions
    n'affecte pas. Désormais `HMAC-SHA-1` (`RV001`).

Ces deux corrections ont été faites **après avoir vu l'échantillon** : l'estimation
honnête de la précision des gravités est donc de l'ordre de **93 %** (56 sur 60),
pas de 100 %. Un nouvel échantillon, tiré après les corrections, serait nécessaire
pour confirmer l'amélioration.

### Premier échantillon (version 1.0.0, quatre dépôts)

60 alertes (graine 2026) : 58 correctes ; 1 bug (`HMAC.new(…, digestmod=variable)`
déclaré conforme), corrigé ; 1 imprécision (`SHA-512/256` nommé `SHA-512`),
corrigée. Sur les alertes critiques et élevées de ces dépôts, la règle `CR010`
(mot de passe haché trop vite) avait produit **4 faux positifs sur 4** : le hachage
rapide y était une étape de bcrypt ou de PBKDF2. Elle ne se déclenche plus dans une
fonction qui implémente une dérivation de clé.

## 4. Défauts trouvés par les tests, et corrigés

| Défaut | Découvert par |
|---|---|
| Temps cubique sur des appels imbriqués (`f(f(f(…)))`) et quadratique sur des milliers d'affectations : 40 000 affectations dépassaient 2 minutes, 3,8 s aujourd'hui | test de propriétés (Hypothesis) |
| Un `HMAC` au hachage inconnu était déclaré conforme | relecture sur PyCryptodome |
| Le groupe TLS `ffdhe2048` était classé courbe elliptique | tests unitaires de la sonde |
| `getattr`/`ruff --fix` transformait un cas difficile du corpus en cas facile | revue du commit |

## 5. Ce qui n'a pas été mesuré

- le rappel de **toute** la cryptographie : le détecteur de référence ne connaît que
  les motifs listés dans `oracle_recall.py` ;
- la précision sur les certificats et les clés des dépôts ;
- la précision d'un échantillon tiré après les corrections ;
- la comparaison chiffrée avec [CBOMkit](https://github.com/cbomkit/cbomkit) ;
- le comportement sur des projets applicatifs réels de grande taille autres que
  Flask et Django ;
- les langages autres que Python (non pris en charge).
