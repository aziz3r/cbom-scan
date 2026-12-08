# cbom-scan

Inventaire cryptographique (CBOM) et préparation post-quantique.

L'outil exécute les tests d'un projet, lit son code, repère la cryptographie utilisée,
la juge selon une politique et bloque les Pull Requests qui ajoutent un problème.

- Python, JavaScript, TypeScript, Java, shell, SQL, certificats, clés et réglages TLS
- CBOM CycloneDX 1.6 validé contre le schéma officiel
- Deux axes séparés : sécurité actuelle et exposition quantique
- Verdict : bloqué, validé avec réserves, validé
- Sorties terminal, JSON, Markdown, SARIF et page HTML

Un rapport sans alerte ne prouve ni la sécurité ni la conformité d'un projet : voir le
[modèle de menace](docs/threat-model.md).

## Installation

Python 3.11 ou plus récent. Docker pour l'exécution des tests.

```bash
python3.12 -m venv .venv
```

```bash
.venv/bin/pip install -e '.[dev,demo]'
```

## Utilisation

```bash
.venv/bin/cbom-scan mon-projet
```

```bash
.venv/bin/cbom-scan mon-projet --static-only --sarif cbom.sarif --html rapport.html
```

```bash
.venv/bin/cbom-scan mon-projet --tls api.exemple.fr:443
```

N'utilisez `--tls` que sur des serveurs que vous possédez ou êtes autorisé à tester.

| Option | Effet |
|---|---|
| `--static-only` | Ne rien exécuter |
| `--execute CMD` | Commande à exécuter (les tests sont détectés par défaut) |
| `--sandbox IMAGE` / `--no-sandbox` | Image Docker à utiliser / exécuter sur la machine |
| `--execute-timeout S` | Durée maximale de l'exécution (900 s) |
| `--no-explore`, `--explore-seconds S` | Appels des fonctions non testées |
| `--learned F`, `--no-learn` | Base apprise |
| `--runtime F` | Croiser avec les observations de `cbom-trace` |
| `--cbom F`, `--no-cbom` | CBOM (`cbom.json` par défaut) |
| `--format table\|json\|markdown` | Sortie standard |
| `--sarif`, `--markdown`, `--json-out`, `--html` | Rapports supplémentaires |
| `--write-baseline F`, `--baseline F` | Accepter la dette actuelle, bloquer la nouvelle |
| `--strict-pqc` | Bloquer aussi les usages vulnérables au quantique |
| `--min-score N` | Seuil d'hygiène |
| `--fail-on-incomplete` | Bloquer quand une partie n'a pas été analysée |
| `--config F`, `--no-config` | Configuration ([exemple](.cbomscan.example.yml)) |
| `--exclude MOTIF`, `--hide-ok`, `--jobs N` | Filtrage et parallélisme |

| Code de sortie | Signification |
|--:|---|
| 0 | Validé, ou validé avec réserves |
| 1 | Bloqué par la politique |
| 2 | Analyse impossible |

## Exécution des tests

Certains algorithmes ne sont connus qu'à l'exécution. Par défaut :

1. les tests sont détectés (`pytest` ou `npm test`) ;
2. pour Python, une image Docker est préparée à partir des dépendances. Cette étape
   utilise le réseau et lance leur code d'installation ;
3. les tests tournent dans un conteneur sans réseau ni privilège, sur une copie du
   projet (sans `.git`, `.env` ni environnement virtuel) ;
4. chaque résultat indique sur quoi il repose.

| Preuve | Signification |
|---|---|
| observé à l'exécution | l'appel a eu lieu avec cet algorithme |
| lu, ligne exécutée | la ligne a tourné, l'appel n'est pas surveillé |
| lu, atteint avec des valeurs inventées | atteint hors des tests |
| lu, jamais exécuté | aucun test n'a parcouru la ligne (Python 3.12+) |
| lu seulement | impossible de savoir si le code a tourné |

Pour une ligne jamais exécutée, la fonction qui la contient est appelée avec des valeurs
inventées, dans le conteneur uniquement. Ce qui n'est découvert qu'ainsi reste « à
vérifier » (`GN002`) et ne bloque pas.

La préparation automatique et le suivi des lignes concernent Python. Pour Node et Java,
fournissez une image avec `--sandbox`. L'interface web n'exécute jamais rien.

L'observation peut aussi être faite à part :

```bash
.venv/bin/cbom-trace -o runtime.json -- pytest -q
```

| Langage | Mécanisme | Limite |
|---|---|---|
| Python | crochets chargés au démarrage | un nom importé avant eux n'est pas vu |
| Node | `NODE_OPTIONS=--require` | pas le navigateur |
| Java | Flight Recorder (21+) et agent (24+) | avant Java 24, ni mode ni taille de clé |

## Base apprise

Ce que l'exécution révèle et que la lecture ne voit pas est noté dans
`cbom-learned.yml`, à versionner avec le projet.

| `status` | Effet |
|---|---|
| `pending` | « à vérifier » (`GN003`), non bloquant |
| `confirmed` | jugé comme le reste |
| `rejected` | ignoré |

La base ne retire jamais une alerte issue du code. Après la mise à jour d'une
bibliothèque, vérifiez ses entrées.

## Ce qui est lu

| Contenu | Méthode |
|---|---|
| Python, JavaScript, TypeScript, Java (et notebooks, Vue, Svelte) | arbre syntaxique, imports et constantes suivis entre fichiers |
| Shell, `RUN` des Dockerfile, SQL | commandes et appels de fonctions |
| Certificats, clés, configurations TLS | format du fichier |
| Clés écrites en dur, nonce répété (Python) | lecture, et exécution pour le nonce |
| AWS, Azure, Google KMS, PKCS#11 (Python) | appels reconnus, pas la configuration du fournisseur |
| Programmes compilés | symboles et constantes connus, indicatif (`GN004`) |
| Kotlin, Go, Rust, C/C++, C#, Ruby, PHP, Swift et autres | recherche de noms, indicative (`GN001`) |
| Dépendances déclarées | listées dans le CBOM ; pas de recherche de vulnérabilités |

Bibliothèques reconnues :

| Langage | Bibliothèques |
|---|---|
| Python | `hashlib`, `hmac`, `ssl`, `cryptography`, PyCryptodome, pyOpenSSL, PyJWT, python-jose, `requests`, `httpx`, bcrypt, argon2 |
| JavaScript, TypeScript | `crypto` de Node, Web Crypto, `jsonwebtoken`, CryptoJS, bcrypt, argon2 |
| Java | JCA/JCE, commons-codec, Guava |

## Exceptions

Sur la ligne signalée ou la ligne de commentaire au-dessus (`#` ou `//`) :

```python
# cbom-scan: ignore[CR001] reason="clé de cache" until=2027-06-30
digest = hashlib.md5(payload).hexdigest()
```

La raison est obligatoire. Les exceptions actives restent listées dans les rapports.

## Contrôle de Pull Request

1. Copiez [`docs/workflows/cbom-gate.yml`](docs/workflows/cbom-gate.yml) dans
   `.github/workflows/` et remplacez `REF` par un SHA de commit.
2. Rendez le job obligatoire dans la protection de branche.

La référence, la configuration et la base apprise viennent de la branche de base. Les
entrées `execute` et `test-command` règlent l'exécution.

## Interface web locale

```bash
.venv/bin/cbom-scan --serve examples
```

Ouvrez <http://127.0.0.1:8765>. Seul le dossier indiqué est lisible. Le serveur n'écoute
que sur la machine ; arrêtez-le après usage.

## Docker

```bash
docker build -t cbom-scan .
```

```bash
docker run --rm --network none -v "$PWD/examples/pqc:/src:ro" cbom-scan /src --no-cbom
```

## Exemples

| Exemple | Hygiène | Préparation PQC | Décision |
|---|--:|--:|---|
| [`vulnerable`](examples/vulnerable) | 49 | 0 | Bloqué |
| [`transition`](examples/transition) | 100 | 0 | Passe, avec alertes |
| [`pqc`](examples/pqc) | 100 | 100 | Passe |

La page [`demo/index.html`](demo/index.html) compare les trois (`scripts/build_demo.py`).

## Architecture

```mermaid
flowchart LR
  T[Tests du projet] --> R[Observation]
  S[Code, certificats, configurations] --> A[Analyseurs]
  R --> F[Faits]
  A --> F
  P[(rules.yaml, algorithms.yaml)] --> J[Politique]
  F --> J
  J --> D[Exceptions, baseline, scores]
  D --> O[Terminal, CBOM, SARIF, PR, HTML]
```

Les analyseurs rapportent des faits ; les gravités sont dans
[`rules.yaml`](src/cbomscan/data/rules.yaml), documentées dans
[`docs/rules.md`](docs/rules.md) et [`docs/scoring.md`](docs/scoring.md).

## Qualité et limites

Mesures détaillées dans [`benchmarks/REVIEW.md`](benchmarks/REVIEW.md) et
[`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

- Le rappel dépend fortement de la référence : 98 à 99 % face à un détecteur par motifs,
  mais 39 usages sur 55 face à CBOMkit, après correction des oublis relevés.
- La précision n'a été relue que sur un échantillon, sans relecteur indépendant.
- L'exécution ne voit que les chemins parcourus, et un programme hostile peut la tromper.
- Une bibliothèque inconnue et jamais exécutée peut passer inaperçue.

## Développement

```bash
.venv/bin/ruff check . && .venv/bin/mypy && .venv/bin/coverage run -m pytest -q && .venv/bin/coverage report
```

Voir [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md) et
[SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE).
