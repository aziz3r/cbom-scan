# cbom-scan

**Inventaire cryptographique et préparation post-quantique pour les projets Python.**

`cbom-scan` répond à trois questions : *où* la cryptographie est-elle utilisée ?
*qu'est-ce qui* est faible aujourd'hui ou vulnérable demain ? et *cette Pull
Request* ajoute-t-elle un problème ?

- Analyse du code par arbre syntaxique, avec résolution des alias d'import et des constantes simples
- Certificats et clés du dépôt, inspection TLS facultative d'un serveur
- **CBOM CycloneDX 1.6**, validé contre le schéma officiel avant écriture
- Deux axes séparés : sécurité actuelle et exposition quantique
- Contrôle de PR qui ne bloque, parmi les alertes, que **les nouvelles** violations
- Sorties terminal, JSON, Markdown, SARIF et page HTML interactive

> Autorisé à fusionner ne veut pas dire prêt pour le post-quantique. Et un rapport
> propre ne prouve aucune conformité : lisez le [modèle de menace](docs/threat-model.md).

## Installation

Python 3.11 ou plus récent.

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
| `--config F` / `--no-config` | Configuration ([exemple](.cbomscan.example.yml)) |
| `--exclude MOTIF`, `--hide-ok` | Filtrage |

| Code de sortie | Signification |
|--:|---|
| 0 | Validé |
| 1 | Bloqué par la politique |
| 2 | Analyse impossible, ou analyse réseau incomplète sans autre violation |

Un fichier avec une erreur de syntaxe, trop gros ou écrit dans un autre langage
est signalé dans la couverture, mais ne change pas le code de sortie.

### Exceptions

Sur la ligne signalée, ou sur la ligne de commentaire juste au-dessus :

```python
# cbom-scan: ignore[CR001] reason="clé de cache, aucune propriété de sécurité" until=2027-06-30
digest = hashlib.md5(payload).hexdigest()
```

La raison est obligatoire. Une exception expirée ne s'applique plus. Les
exceptions actives restent listées dans les rapports. Elles ne concernent que le
code Python.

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
    A[Code Python]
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
  analyzers/    python_analyzer.py, pyresolve.py, pki.py, tls.py
  reporters/    terminal, cbom, sarif, markdown, html
  data/         rules.yaml, algorithms.yaml, report.html
  policy.py     scoring.py     baseline.py     scanner.py     cli.py
```

## Mesures

Médiane de 3 analyses sur un Mac ARM, aux commits figés ([détails](benchmarks/RESULTS.md)) :

| Dépôt | Fichiers Python | Certificats et clés | Analyse |
|---|--:|--:|--:|
| python-jose | 38 | 0 | 0,18 s |
| PyJWT | 26 | 9 | 0,25 s |
| Paramiko | 70 | 26 | 0,74 s |
| PyCryptodome | 264 | 246 | 2,80 s |

La génération et la validation du CBOM s'ajoutent à ce temps (0,02 à 0,54 s).

**Qualité** ([détails et réserves](benchmarks/REVIEW.md)) :

- corpus annoté : précision 100 %, rappel 85,1 % cas difficiles compris. Le corpus
  a le même auteur que l'outil : ce chiffre sert surtout contre les régressions ;
- 60 alertes réelles tirées au hasard : 58 correctes, 1 bug (corrigé depuis), 1
  imprécision. Relecture non indépendante ;
- la règle `CR010`, fondée sur les noms de variables, a donné 4 faux positifs sur
  4 dans le code de PyCryptodome qui implémente bcrypt et OpenSSH ;
- le rappel sur des dépôts réels n'a pas été mesuré.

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
.venv/bin/pytest -q
```

```bash
.venv/bin/python benchmarks/evaluate_corpus.py
```

Pour ajouter une règle : modifiez `rules.yaml` (l'ordre compte), ajoutez un test,
puis lancez `scripts/build_rules_doc.py`. Pour reconnaître une API : ajoutez un
gestionnaire dans `python_analyzer.py` et un cas positif **et** un cas piège.

## Pistes d'évolution

TypeScript et Java, fichiers de configuration serveur, suivi des objets entre
fonctions, étiquette `SHA-512/256`, réduction des faux positifs de `CR010`,
dépendances verrouillées.

## Licence

[Apache-2.0](LICENSE).
