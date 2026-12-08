# cbom-scan

**Inventaire cryptographique et préparation post-quantique pour les projets Python, JavaScript, TypeScript et Java.**

`cbom-scan` répond à trois questions : *où* la cryptographie est-elle utilisée ?
*qu'est-ce qui* est faible aujourd'hui ou vulnérable demain ? et *cette Pull
Request* ajoute-t-elle un problème ?

- Analyse du code par arbre syntaxique (Python, JavaScript, TypeScript, Java), avec résolution des imports et des constantes
- Verdict à trois niveaux : bloqué, **validé avec réserves** (les zones non vues sont listées), validé
- Certificats et clés du dépôt, inspection TLS facultative d'un serveur
- **CBOM CycloneDX 1.6**, validé contre le schéma officiel avant écriture
- Deux axes séparés : sécurité actuelle et exposition quantique
- Contrôle de PR qui ne bloque, parmi les alertes, que **les nouvelles** violations
- Sorties terminal, JSON, Markdown, SARIF et page HTML interactive

> Autorisé à fusionner ne veut pas dire prêt pour le post-quantique. Et un rapport
> propre ne prouve aucune conformité : lisez le [modèle de menace](docs/threat-model.md).

## Installation

Python 3.11 ou plus récent (pour exécuter l'outil, quel que soit le langage analysé).

```bash
python3.12 -m venv .venv
```

```bash
.venv/bin/pip install -e '.[dev,demo]'
```

## Démonstration

```bash
.venv/bin/cbom-scan examples/vulnerable
```

| Exemple | Hygiène | Préparation PQC | Décision |
|---|--:|--:|---|
| [`vulnerable`](examples/vulnerable) : MD5 sur des mots de passe, RSA-1024, ECDSA | 49 | 0 | **Bloqué** |
| [`transition`](examples/transition) : Argon2id, RSA-3072, ECDSA | 100 | 0 | Passe, avec alertes |
| [`pqc`](examples/pqc) : Argon2id, X25519 + ML-KEM-768, ML-DSA-65 | 100 | 100 | Passe |

La ligne du milieu est la plus instructive : aucune pénalité d'hygiène, mais rien
n'est prêt pour le quantique.

La page [`demo/index.html`](demo/index.html), générée à partir de vraies analyses,
permet de comparer les trois états. Pour la régénérer :

```bash
.venv/bin/python scripts/build_demo.py
```

## Lire et exécuter

Par défaut, `cbom-scan` **exécute les tests du projet**, puis lit tout le code, puis
juge. Certains algorithmes ne sont connus qu'à l'exécution (variable
d'environnement, configuration, appel construit), et la lecture montre ce que les
tests n'ont pas touché.

```bash
.venv/bin/cbom-scan mon-projet
```

1. Les tests sont détectés (`pytest`, ou `npm test`) ; `--execute "commande"` les remplace.
2. Pour Python, une image Docker est préparée à partir de vos dépendances, puis
   réutilisée tant qu'elles ne changent pas. **Cette préparation utilise le réseau** et
   lance le code d'installation des dépendances.
3. Les tests tournent dans un conteneur **sans réseau**, sans privilège, sans dossier de
   la machine monté, sur une copie jetable (ni `.git`, ni `.env`, ni environnement virtuel).
4. Chaque résultat dit sur quoi il repose :

| Preuve | Signification |
|---|---|
| observé à l'exécution | l'appel a eu lieu, avec cet algorithme |
| lu, ligne exécutée | la ligne a tourné, mais l'appel n'est pas surveillé (Python) |
| lu, jamais exécuté | écrit dans le code, aucun test ne l'a parcouru (Python 3.12+) |
| lu seulement | impossible de savoir si le code a tourné |

Le verdict reste **« avec réserves »** si rien n'a pu être exécuté (pas de test, Docker
absent, échec) ou si un usage cryptographique n'a jamais été exécuté.

| Option | Effet |
|---|---|
| `--static-only` | ne rien exécuter, pour un code inconnu |
| `--sandbox IMAGE` | utiliser votre image (elle doit contenir `python3` et les dépendances) |
| `--no-sandbox` | exécuter sur votre machine, avec vos droits : code de confiance uniquement |

### Les lignes que les tests n'atteignent pas

Si une ligne cryptographique n'a pas tourné, `cbom-scan` appelle la fonction qui la
contient avec des **valeurs inventées** : constantes comparées dans le code, attributs
et clés consultés, variables d'environnement, clés jetables. Toujours **dans le
conteneur**, jamais avec `--no-sandbox`.

Une valeur inventée peut ne jamais se produire en réalité. Donc :

- une ligne ainsi atteinte est marquée « lu, atteint avec des valeurs inventées » ;
- un algorithme découvert seulement ainsi est « à vérifier » (règle `GN002`) : il ne
  bloque pas, ne compte dans aucun score et ne remplace aucune alerte.

Le succès est **partiel** : une branche qui exige plusieurs conditions à la fois, un
objet complexe ou un état préalable reste souvent hors d'atteinte
([mesure](benchmarks/REVIEW.md)). `--explore-seconds` règle le temps accordé (60 s),
`--no-explore` coupe ces appels.

### La base qui apprend

Quand l'exécution révèle un algorithme que la lecture ne voyait pas, il est noté dans
`cbom-learned.yml`, à la racine du projet (à versionner) :

- une fonction d'une **bibliothèque inconnue** (`coffre:proteger` utilise MD5) ;
- une fonction du **projet** dont l'algorithme est choisi à l'exécution.

Les lectures suivantes s'en servent, même sans exécution. Chaque entrée a un état :

| `status` | Effet |
|---|---|
| `pending` (à la création) | alerte « à vérifier » (`GN003`), jamais bloquante, hors des scores |
| `confirmed` | jugé par les mêmes règles que le reste, peut bloquer |
| `rejected` | ignoré |

La base **ne retire jamais une alerte** trouvée dans le code. Elle n'apprend ni des
valeurs inventées, ni des fichiers de test. Si une fonction du projet change, son entrée
confirmée redevient « à vérifier ». Après la mise à jour d'une bibliothèque, vérifiez
ses entrées : l'outil ne le détecte pas. Dans l'action GitHub, la base vient de la
branche principale et n'est pas enrichie. Options : `--learned F`, `--no-learn`.

La préparation automatique ne concerne que Python. Pour Node et Java, fournissez une
image avec `--sandbox`. Les images `cbom-run:*` restent sur la machine.

On peut aussi observer à part, puis croiser :

```bash
.venv/bin/cbom-trace -o runtime.json -- pytest -q
```

```bash
.venv/bin/cbom-scan . --runtime runtime.json
```

Le rapport distingue ce qui est **confirmé**, ce que **seule l'exécution** a vu (les
alertes « inconnu » correspondantes disparaissent ; **une alerte bloquante n'est jamais
effacée**) et ce qui n'a **pas été exécuté**.

| Langage | Mécanisme | Limites |
|---|---|---|
| Python | crochets chargés au démarrage | un nom importé avant les crochets n'est pas vu |
| Node (CommonJS et ES) | `NODE_OPTIONS=--require` | pas le navigateur |
| Java | JDK Flight Recorder (21+) et agent (24+) | avant Java 24 : algorithme seul, sans mode ni taille de clé |

> L'exécution ne voit que ce que vos tests parcourent : elle complète la lecture, elle
> ne la remplace pas, et elle ne prouve jamais qu'un projet est sûr. L'interface web
> locale n'exécute jamais rien.

## Interface web locale

```bash
.venv/bin/cbom-scan --serve examples
```

Ouvrez ensuite <http://127.0.0.1:8765>. Pour analyser vos propres projets,
remplacez `examples` par le dossier qui les contient : c'est le **seul** dossier
que l'interface pourra lire. `--port` change le port, Ctrl+C arrête le serveur.

L'interface choisit un dossier, lance l'analyse et propose le CBOM et le SARIF au
téléchargement. Elle n'écrit rien sur le disque et ne fait pas d'inspection TLS.
Elle écoute uniquement sur votre machine, mais tout programme local peut s'y
connecter : arrêtez-la après usage et ne l'exposez jamais sur un réseau
([protections](src/cbomscan/server.py)).

## Utilisation

```bash
.venv/bin/cbom-scan ./mon-projet --sarif cbom.sarif --html rapport.html
```

```bash
.venv/bin/cbom-scan ./mon-projet --tls api.exemple.fr:443
```

**N'utilisez `--tls` que sur des serveurs que vous possédez ou êtes autorisé à tester.**

| Option | Effet |
|---|---|
| `--cbom FICHIER` / `--no-cbom` | Emplacement du CBOM (`cbom.json` par défaut) |
| `--format table\|json\|markdown` | Sortie standard |
| `--sarif`, `--markdown`, `--json-out`, `--html` | Rapports supplémentaires |
| `--write-baseline F` puis `--baseline F` | Accepter la dette actuelle, bloquer la nouvelle |
| `--strict-pqc` | Bloquer aussi les usages vulnérables au quantique |
| `--min-score N` | Seuil d'hygiène facultatif, appliqué à tout le dépôt |
| `--runtime F` | Croiser avec les observations de `cbom-trace` |
| `--execute CMD` | Commande à exécuter (détectée par défaut) |
| `--static-only` | Ne rien exécuter |
| `--no-explore` | Ne pas appeler les fonctions non testées |
| `--learned F` / `--no-learn` | Base apprise à utiliser / ne pas l'enrichir |
| `--explore-seconds S` | Temps accordé à ces appels (60 s) |
| `--sandbox IMAGE` | Image Docker à utiliser |
| `--no-sandbox` | Exécuter sur cette machine |
| `--execute-timeout S` | Durée maximale de l'exécution (900 s) |
| `--jobs N` | Processus d'analyse (automatique au-delà de 300 fichiers ; 1 : séquentiel) |
| `--fail-on-incomplete` | Bloquer aussi quand une partie du projet n'a pas pu être analysée |
| `--config F` / `--no-config` | Configuration ([exemple](.cbomscan.example.yml)) |
| `--exclude MOTIF`, `--hide-ok` | Filtrage |

| Code de sortie | Signification |
|--:|---|
| 0 | Validé, ou validé avec réserves |
| 1 | Bloqué par la politique |
| 2 | Analyse impossible, ou analyse réseau incomplète sans autre violation |

### Ce qui est lu

- Code Python, JavaScript, TypeScript, Java, **notebooks**, composants Vue et Svelte,
  scripts sans extension, fichiers minifiés (jusqu'à 5 Mo, `max_file_mb`).
- **Clés privées écrites dans le code** ou la configuration, et protocoles TLS des
  fichiers nginx, Apache, HAProxy, `.env`.
- Les valeurs sont **suivies d'un fichier à l'autre** : constantes, réexports, et en
  Python les arguments passés par les appelants d'une fonction.
- Dossiers de dépendances : ignorés, sauf s'ils sont suivis par Git. `build/` et
  `dist/` : lus, sauf si Git les ignore.
- **Bibliothèques cryptographiques déclarées** (`requirements.txt`, `pyproject.toml`,
  `package.json`, `pom.xml`, Gradle) : listées dans le CBOM avec leur niveau de prise
  en charge. Ce n'est pas une recherche de vulnérabilités.

### Ce que « validé » veut dire

Aucun analyseur ne peut prouver qu'un projet est sûr. Un fichier illisible en
partie, trop gros, minifié, écrit dans un autre langage, un `exec` sur une chaîne
inconnue ou une bibliothèque non prise en charge donnent le verdict **validé avec
réserves**, avec la liste. Le code de sortie reste 0, sauf avec
`--fail-on-incomplete` (ou `fail_on_incomplete: true`).

### Langages et bibliothèques reconnus

| Langage | Reconnu |
|---|---|
| Python | `hashlib`, `hmac`, `ssl`, `cryptography`, PyCryptodome, pyOpenSSL, PyJWT, python-jose, `requests`, `httpx`, bcrypt, argon2 |
| JavaScript, TypeScript | `crypto` de Node, Web Crypto (`subtle`), options TLS, `jsonwebtoken`, CryptoJS, bcrypt, argon2 |
| Java | JCA/JCE (`MessageDigest`, `Cipher`, `KeyPairGenerator`, `Signature`, `Mac`, `SSLContext`…), TrustManager et HostnameVerifier permissifs, commons-codec, Guava |

La reconnaissance Python est la plus mûre. JavaScript et Java n'ont été mesurés
que sur quatre bibliothèques ; TypeScript seulement sur des exemples.

### Autres langages : recherche textuelle

Kotlin, Go, Rust, C/C++, C#, Ruby, PHP, Swift, Scala, Dart, Objective-C, Groovy,
Perl, Lua, Elixir et PowerShell **ne sont pas analysés**. Un filet de sécurité y
cherche seulement des noms d'algorithmes risqués (MD5, SHA-1, DES, RC4, RSA,
courbes elliptiques, anciens TLS, vérification de certificat désactivée), hors
commentaires et phrases.

- Chaque résultat (règle `GN001`) est **à vérifier** : il ne bloque pas, même avec
  `--strict-pqc`, et ne compte dans aucun score.
- Un nom présent n'est pas forcément un usage (déclaration, constante, table), et
  un usage qui ne nomme pas l'algorithme échappe à la recherche.
- Le verdict reste **validé avec réserves**.
- Pour la couper : `disabled_rules: [GN001]`.

### Au-delà du code applicatif

| Contenu | Ce qui est vu | Limite |
|---|---|---|
| Scripts shell, `RUN` des Dockerfile | commandes et options : `openssl`, `curl -k`, `wget`, `git`, `ssh-keygen`, `md5sum` | commandes construites à l'exécution |
| SQL | fonctions MySQL, pgcrypto, SQL Server (`MD5()`, `HASHBYTES`, `gen_salt`…) | essayé surtout sur des exemples |
| Clés écrites en dur (Python) | clé littérale passée à un chiffrement, un HMAC ou un JWT ; sa valeur n'est jamais conservée | les clés passées par plusieurs fonctions |
| Nonce répété (à l'exécution, Python) | même clé et même nonce pour deux messages différents (AES-GCM, CCM, OCB, ChaCha20-Poly1305) | d'un lancement ou d'un serveur à l'autre ; les autres API |
| AWS, Azure, Google KMS, PKCS#11 (Python) | l'algorithme demandé dans le code | la configuration réelle chez le fournisseur ; essayé seulement sur des exemples |
| Programmes compilés | symboles et tables connus (`GN004`, jamais bloquant) | un indice seulement : code dépouillé ou obscurci invisible |

### Exceptions

Sur la ligne signalée, ou sur la ligne de commentaire juste au-dessus :

```python
# cbom-scan: ignore[CR001] reason="clé de cache, aucune propriété de sécurité" until=2027-06-30
digest = hashlib.md5(payload).hexdigest()
```

La raison est obligatoire. Une exception expirée ne s'applique plus. Les
exceptions actives restent listées dans les rapports. Le commentaire s'écrit avec
`#` ou `//`.

## Contrôle de Pull Request

1. Copiez [`docs/workflows/cbom-gate.yml`](docs/workflows/cbom-gate.yml) dans
   `.github/workflows/` du dépôt à protéger et remplacez `REF` par un SHA de commit.
2. Dans les règles de protection de branche, rendez le job **obligatoire**. Sans
   cela, un échec n'empêche pas la fusion.

L'action analyse la branche de base pour construire la référence, puis la tête de
la PR. Elle publie un commentaire unique, mis à jour à chaque push, et joint le
CBOM, le SARIF et le rapport HTML aux artefacts. La référence et le fichier
`.cbomscan.yml` viennent **de la branche de base** (fichier à la racine du dépôt).

## Docker

```bash
docker build -t cbom-scan .
```

```bash
docker run --rm --network none -v "$PWD/examples/pqc:/src:ro" cbom-scan /src --no-cbom
```

Pour écrire des rapports, montez un second dossier accessible en écriture à
l'utilisateur du conteneur (UID 10001).

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    A[Code Python, JS/TS, Java]
    B[Certificats et clés]
    C[Serveur TLS facultatif]
  end
  A --> D[Tree-sitter + résolution de noms]
  B --> E[Analyseur PKI]
  C --> F[Sonde TLS]
  D --> G[Faits : Asset]
  E --> G
  F --> G
  H[(rules.yaml<br/>algorithms.yaml)] --> I[Moteur de politique]
  G --> I
  I --> J[Exceptions et baseline]
  J --> K[Scores et décision]
  K --> L[Terminal / JSON / HTML]
  K --> M[CBOM CycloneDX 1.6]
  K --> N[SARIF / commentaire de PR]
```

Le principe central : **les analyseurs rapportent des faits, ils ne jugent pas.**
Les gravités et les recommandations sont dans
[`rules.yaml`](src/cbomscan/data/rules.yaml), documentées dans
[`docs/rules.md`](docs/rules.md). Les scores sont détaillés dans
[`docs/scoring.md`](docs/scoring.md).

```
src/cbomscan/
  analyzers/    python_analyzer.py, pyresolve.py, javascript_analyzer.py,
                java_analyzer.py, common.py, containers.py, text_analyzer.py, pki.py, tls.py
  runtime/      trace.py, merge.py, hooks/ (analyse dynamique)
  discovery.py  project.py (suivi entre fichiers)  dependencies.py
  reporters/    terminal, cbom, sarif, markdown, html
  data/         rules.yaml, algorithms.yaml, report.html
  policy.py     scoring.py     baseline.py     scanner.py     cli.py
```

## Mesures

Médiane de 3 analyses sur un Mac ARM **très chargé**, aux commits figés
([détails](benchmarks/RESULTS.md)). Une machine au repos donne des temps plus bas.

| Dépôt | Fichiers Python | Certificats et clés | Analyse |
|---|--:|--:|--:|
| PyJWT | 26 | 9 | 0,38 s |
| Flask | 83 | 0 | 0,63 s |
| Paramiko | 70 | 26 | 0,96 s |
| cryptography | 245 | 1 338 | 4,30 s |
| PyCryptodome | 264 | 246 | 4,66 s |
| Django | 2 943 | 0 | 12 à 24 s |

L'analyse de Django est répartie sur 8 processus : **12 s** quand le processeur est
disponible, mais aucun gain (21 à 24 s) quand la machine est saturée par ailleurs.

La génération et la validation du CBOM s'ajoutent à ce temps (jusqu'à 7 s).

**Qualité** ([méthode, réserves et limites](benchmarks/REVIEW.md)) :

- plus de 620 tests, couverture de 93 % (lignes et branches), `ruff` et `mypy --strict`
  sans erreur ;
- **rappel sur des dépôts réels**, contre des détecteurs de référence indépendants :
  Python 98,5 % (8 dépôts, 3 127 références), JavaScript et Java 99,8 % (4 dépôts,
  461 références). Ces dépôts sont des bibliothèques observées pendant le
  développement : ne l'attendez pas sur n'importe quel projet ;
- **précision** : sur 90 alertes tirées au hasard, le fait annoncé est exact dans les
  90 cas, avec 3 gravités contestables. Relecture non indépendante, échantillon fait
  surtout de tests de bibliothèques ;
- **analyse dynamique** essayée sur la suite réelle de PyJWT (résultats des tests
  inchangés, 21 usages supplémentaires vus). Node et Java, et TypeScript en statique,
  ne sont vérifiés que sur des exemples.

**Aucun outil de ce type n'est sans erreur.** Relisez les alertes et les zones aveugles.

## Positionnement

[CBOMkit](https://github.com/cbomkit/cbomkit) (PQCA) est un projet plus large qui
produit lui aussi des CBOM. `cbom-scan` vise un contrôle de PR léger, sans serveur,
avec des recommandations selon l'usage, une priorité de migration configurable et
une politique lisible en YAML. Aucune comparaison chiffrée n'a été faite.

## Contexte

- Le NIST a publié FIPS 203 (ML-KEM), 204 (ML-DSA) et 205 (SLH-DSA) en août 2024.
  HQC a été sélectionné en 2025 comme mécanisme de secours ; vérifiez l'état de sa
  norme avant de le citer comme standard.
- RSA et les courbes elliptiques seraient cassés par un ordinateur quantique
  suffisamment puissant. La collecte de données chiffrées pour les déchiffrer plus
  tard rend l'établissement de clé prioritaire.
- Les calendriers (Union européenne, ANSSI, NIST) évoluent et n'ont pas tous la
  même portée. Citez le texte officiel en vigueur.

## Développement

```bash
.venv/bin/ruff check . && .venv/bin/mypy && .venv/bin/coverage run -m pytest -q && .venv/bin/coverage report
```

Voir [CONTRIBUTING.md](CONTRIBUTING.md) pour les règles de conception, l'ajout d'une
API ou d'une règle, et [CHANGELOG.md](CHANGELOG.md). Pour signaler une vulnérabilité :
[SECURITY.md](SECURITY.md).

## Pistes d'évolution

Mesurer la précision sur des applications réelles avec un relecteur indépendant,
essayer l'analyse dynamique sur de vrais jeux de tests, suivi des types d'objets,
Go et C#, comparaison chiffrée avec CBOMkit, publication sur PyPI.

## Licence

[Apache-2.0](LICENSE).
