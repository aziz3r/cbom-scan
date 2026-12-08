# Évaluation de la qualité

Ce document dit **ce qui a été mesuré, comment, et ce qui ne l'a pas été**. Les
chiffres viennent des exécutions de la version 1.2.0 ; les commandes pour les
refaire sont indiquées.

Ni le corpus ni la relecture n'ont été produits par une personne indépendante de
l'auteur de l'outil. Ils servent à repérer des erreurs, pas à certifier une qualité.

## 1. Corpus annoté (non-régression)

```bash
python benchmarks/evaluate_corpus.py
```

| Périmètre | Détections attendues | Précision | Rappel |
|---|--:|--:|--:|
| Hors cas difficiles (Python, JavaScript, Java) | 60 | 100 % | 100 % |
| Corpus complet | 72 | 100 % | 93,1 % |

Le corpus et le détecteur ont le même auteur : **ces chiffres sont optimistes**.
En 1.2.0, les 7 cas difficiles de la version précédente sont devenus détectables ;
l'annotation de `apply(hashlib.md5, …)` a été déplacée à la ligne où la fonction est
transmise, qui est celle que l'outil signale. Cinq nouveaux cas, toujours manqués,
ont été ajoutés : nom construit par concaténation, fonction renvoyée par une
fonction, élément de liste, attribut d'un autre objet, variable de boucle.

JavaScript et Java ont en plus été mesurés sur du code réel (section 6). TypeScript
n'est vérifié que par des exemples.

## 2. Rappel Python sur du code réel, contre un détecteur de référence indépendant

```bash
python benchmarks/oracle_recall.py --repos <dossier> --misses 60
```

Le détecteur de référence n'utilise ni Tree-sitter ni une ligne de cbom-scan : il
passe par `tokenize` (bibliothèque standard), retire commentaires et chaînes, puis
cherche des motifs d'appels cryptographiques sur chaque ligne logique. Un appel est
« retrouvé » si cbom-scan a signalé un actif dans la même ligne logique.

| Dépôt | Références | Retrouvées | Rappel brut | En 1.1.0 |
|---|--:|--:|--:|--:|
| python-jose | 113 | 112 | 99,1 % | 99,1 % |
| PyJWT | 174 | 173 | 99,4 % | 13,2 % |
| Paramiko | 22 | 22 | 100 % | 100 % |
| PyCryptodome | 1 425 | 1 408 | 98,8 % | 98,8 % |
| cryptography | 1 365 | 1 341 | 98,2 % | 98,2 % |
| pyOpenSSL | 15 | 11 | 73,3 % | 73,3 % |
| Flask | 1 | 1 | 100 % | 100 % |
| Django | 12 | 12 | 100 % | 100 % |
| **Total** | **3 127** | **3 080** | **98,5 %** | **93,7 %** |

Par catégorie : hachage 98,6 %, chiffrement 99,7 %, clé publique 96,0 %,
dérivation et MAC 99,3 %, jeton 99,3 %, TLS et aléa 20,0 % (5 références seulement).

Le gain vient presque entièrement du suivi des instances `PyJWT` par les fixtures
pytest typées. C'est un motif propre aux tests de PyJWT : **n'attendez pas le même
gain sur une application ordinaire**. Les manqués restants sont surtout du bruit du
détecteur de référence (enregistrement de classes, constantes), des imports relatifs
à l'intérieur des bibliothèques elles-mêmes et des imports faits dans une autre méthode.

## 3. Relecture manuelle de la précision

Mesure faite sur la **version 1.1.0**, non refaite en 1.2.0. 60 alertes issues du code,
tirées au hasard (graine 11) parmi 3 576, sur les huit dépôts. L'échantillon est dominé par les tests de cryptography et de PyCryptodome.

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
- TypeScript sur du code réel ; des **applications** JavaScript ou Java réelles ;

## 6. JavaScript et Java sur du code réel

```bash
python benchmarks/oracle_polyglot.py --repos <dossier> --misses 40
```

Détecteur de référence indépendant (analyse lexicale puis motifs, sans Tree-sitter),
sur quatre dépôts : `auth0/node-jsonwebtoken` (`b924272`), `brix/crypto-js`
(`ac34a5a`), `jwtk/jjwt` (`fb71496`), `apache/commons-codec` (`ae4d4f3`).

| Dépôt | Références | Avant correction | Après |
|---|--:|--:|--:|
| commons-codec | 108 | 8,3 % | 100 % |
| crypto-js | 204 | 0 % | 100 % |
| jjwt | 8 | 100 % | 100 % |
| node-jsonwebtoken | 141 | 4,3 % | 4,3 % |
| **Total** | **461** | **5,0 %** | **70,7 %** |

**La première mesure était de 5 %**, alors que tous les exemples écrits pour l'outil
réussissaient. C'est la meilleure illustration de la faiblesse d'un corpus maison.

- **node-jsonwebtoken** teste la bibliothèque par `require('../')` : l'outil ne peut pas
  savoir que ce chemin désigne `jsonwebtoken`. En réécrivant cette seule ligne dans
  une copie, comme le ferait un projet utilisateur, le rappel est de **99,3 %**
  (140 sur 141 ; le manqué est un appel à la bibliothèque `jws`).
- Les 100 % portent sur les **motifs du détecteur de référence**, et les corrections
  ont été faites en regardant ces mêmes dépôts : ils ne valent pas pour du code neuf.
- jjwt n'offre que 8 références, car il appelle la JCA à travers ses propres
  utilitaires (`JcaTemplate`), que l'outil signale comme algorithmes non résolus.

Défauts trouvés et corrigés : `CryptoJS` global non reconnu ; classe d'un même paquet
Java ignorée ; 1 245 zones aveugles dues à une bibliothèque qui s'importe elle-même
(16 désormais, et une bibliothèque non analysée compte une fois) ; **3DES-ECB classé
« élevée » au lieu de « critique »**, dans les quatre langages.

### Précision

60 alertes tirées au hasard (graine 11) parmi 492 : la famille d'algorithme était
exacte dans les 60 cas, la variante dans 58 (`CryptoJS.SHA3` avec `outputLength` 224
ou 256 annoncé 512, corrigé). La relecture a aussi révélé que le chiffrement par mot
de passe de CryptoJS, qui dérive la clé avec MD5, n'était pas signalé (corrigé quand
le mot de passe est une chaîne constante). L'échantillon est dominé par les tests de
deux bibliothèques : il ne dit rien de la précision sur une application.

Note : `CryptoJS.SHA3` implémente Keccak d'origine, qui diffère du SHA-3 normalisé
(FIPS 202). L'outil le nomme `SHA3`.


## 7. Version 1.3.0 : suivi entre fichiers, découverte des fichiers, dynamique

| Mesure | 1.2.0 | 1.3.0 |
|---|--:|--:|
| Rappel JavaScript et Java, 4 dépôts (461 références) | 70,7 % | **99,8 %** |
| Rappel Python, 8 dépôts (3 127 références) | 98,5 % | 98,5 % |

Le gain JavaScript vient de la résolution de `require('../')` vers le nom du paquet.
Les réserves de la section 6 demeurent : bibliothèques, et dépôts observés pendant le
développement. **Ces chiffres sont un plancher sur ces dépôts, pas une promesse sur le
vôtre.**

### Précision sur la 1.3.0

90 alertes tirées au hasard (graine 77), 45 sur les 8 dépôts Python (parmi 4 713) et
45 sur les 4 dépôts JavaScript et Java (parmi 684), certificats exclus.

| Échantillon | Fait annoncé exact | Gravité contestable |
|---|--:|--:|
| Python | 45/45 | 0 |
| JavaScript et Java | 45/45 | 3 (SHA-1 d'identifiants Git, imposé par ce format) |

**Réserves :** relecture faite par l'auteur de l'outil ; échantillon dominé par les
tests de bibliothèques cryptographiques, où les algorithmes sont écrits en clair. La
précision sur une application ordinaire reste à mesurer par quelqu'un d'autre.

Régressions trouvées sur les dépôts réels, avant publication, et corrigées :

- 4 501 alertes sur les fichiers de vecteurs de PyCryptodome (une par clé privée) :
  au plus 5 par fichier, avec le total ;
- analyse de PyCryptodome passée de 3 à 57 secondes et de Django de 15 à 40 secondes
  par le suivi des appelants et des réexports, déclenché trop largement.

### Analyse dynamique

- Sur de petits programmes (`tests/test_runtime.py`) : algorithme venant d'une variable
  d'environnement, `getattr` construit, modules ES, Java avec mode et taille de clé.
- **Sur la suite de tests réelle de PyJWT**, dans un conteneur sans réseau : résultat des
  tests identique avec et sans traceur (473 réussis, 4 ignorés) ; 62 événements,
  19 actifs confirmés, 21 usages apportés par l'exécution, 2 inconnues levées,
  165 actifs statiques non confirmés.
- Sur la suite de `cbom-scan` : 630 tests réussis sous traçage.
- Node et Java **n'ont pas été essayés sur la suite d'un projet réel**.
- Java : le mode et la taille de clé exigent Java 24 ou plus (agent) ; entre 21 et 23,
  seul l'algorithme est connu (Flight Recorder).

## 8. Recherche textuelle dans les autres langages (`GN001`)

Essayée sur du code déjà présent sur la machine (Ruby, Perl, C de PHP et d'OpenSSL,
Rust de `cryptography`, C de PyCryptodome). Deux tirages d'environ 60 signalements,
relus par l'auteur :

- premier tirage : 3 noms faux (`ML-DSA` pris pour `DSA`, et `ManageDsaIT`) ;
  la confusion avec `ML-DSA` est corrigée ;
- second tirage : 1 erreur (`!= VERIFY_NONE`, une comparaison), corrigée ensuite.
  Aucun tirage n'a été refait après cette dernière correction.

« Nom exact » ne veut pas dire « usage » : dans ces bibliothèques, beaucoup de
lignes sont des déclarations ou des constantes. **Les cas manqués n'ont pas été
mesurés**, et Go, C#, Kotlin et Swift n'ont été vérifiés que sur des exemples.

## 9. Atteindre les lignes non testées

PyJWT, en ne lançant qu'un fichier de tests pour laisser des lignes non exécutées
(90 s d'exploration au plus) :

| Tests lancés | Lignes non exécutées dans `jwt/` | Atteintes, première version | Après corrections |
|---|--:|--:|--:|
| `test_utils.py` | 7 | 1 | 4 |
| `test_api_jwt.py` | 4 | 0 | 2 |

**Réserves :** échantillon minuscule, un seul projet, et les corrections (classes sous
un `if`, clés réelles, dictionnaires attendus) ont été faites en lisant ces mêmes
lignes. Les clés étant tirées au hasard, le résultat peut varier d'un lancement à
l'autre. Les lignes des fichiers de test ne sont pas comptées.

## 10. Shell, SQL, clés en dur, programmes compilés

Essayés sur des fichiers déjà présents sur la machine, relecture par l'auteur :

- shell : 56 scripts, 21 signalements ; les 12 relus sont exacts (scripts de génération
  de clés d'essai) ;
- SQL : **un seul fichier disponible** : non mesuré ;
- clés en dur : 398 fichiers Python de bibliothèques, 74 signalements, tous dans des
  tests ; aucun projet applicatif essayé ;
- programmes compilés : `libcrypto` et `libssl` signalées, `ls`, `cat`, `git` non ;
  AES n'est pas reconnu dans `libcrypto` sur cette machine (arm64) ;
- services de clés : **exemples seulement**.

Les oublis n'ont été mesurés pour aucun de ces ajouts.

## 11. Comparaison avec CBOMkit

Image `ghcr.io/cbomkit/cbomkit-action@sha256:349cd454bd574ff3011c535bf445328e49031f3f09dfb7285c8a0753a77b32aa`,
sans réseau, 2 Go de mémoire. Fichiers de test écartés des deux côtés (CBOMkit les exclut par défaut).
Django : CBOMkit a échoué après 12 minutes. Java : sans compilation préalable, ce qui le désavantage.

```bash
python benchmarks/compare_cbomkit.py --ours a.json --theirs b.json --root projet --skip-tests
```

Sur 7 projets Python et 2 projets Java, CBOMkit annonce 55 usages ; nous en avons 8 au même endroit.
Les 47 autres ont été relus un par un :

| Nature | Nombre |
|---|--:|
| Oubli réel : clé RSA reconstruite (`RSAPublicNumbers`, `RSAPrivateNumbers`) | 14 |
| Oubli réel : Java, constante passée à une méthode locale (`getDigest(SHA_1)`) | 10 |
| Oubli réel : Java, `new SecretKeySpec(…, "HmacSHA256" / "AES")` | 9 |
| Oubli réel : `aes_key_wrap`, hachage interne d'un `HKDF`, génération de clé DSA | 3 |
| Erreur de CBOMkit : courbes et hachages annoncés sur une génération ML-KEM | 11 |

**Soit 36 oublis réels sur 44 usages corrects trouvés par CBOMkit.** Les 98 à 99 % de rappel mesurés plus
haut ne valaient que pour les motifs connus de notre détecteur de référence, écrit par la même personne.

En sens inverse, nous signalons 169 usages que CBOMkit ne donne pas ; ils n'ont pas été relus ici.

### Après correction

| | Avant | Après |
|---|--:|--:|
| Python : usages de CBOMkit retrouvés (36) | 8 | 23 |
| Java (19) | 0 | 16 |

Les 16 écarts restants : 11 erreurs de CBOMkit ; 3 `SecretKeySpec` HMAC dont il liste le hachage à part
alors que nous disons `HMAC-SHA-256` ; 1 hachage d'un `HKDF`, noté dans son entrée et non à part ;
1 génération de clé DSA à l'intérieur de la bibliothèque `cryptography`, toujours manquée.

**Ces corrections ont été écrites en lisant ces mêmes écarts.** Le résultat montre qu'ils sont comblés,
pas que le rappel est bon sur du code nouveau : aucune mesure sur des projets non observés n'a été faite.

