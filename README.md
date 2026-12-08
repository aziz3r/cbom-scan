<h1 align="center">cbom-scan</h1>

<p align="center">
  <strong>Savoir quelle cryptographie un projet utilise vraiment,<br>
  ce qui est faible aujourd'hui, et ce qui tombera avec l'ordinateur quantique.</strong><br>
  L'outil exécute les tests, lit tout le code, dit sur quelle preuve repose chaque résultat,<br>
  produit un inventaire standard (CBOM) et bloque les Pull Requests qui ajoutent un problème.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Tree--sitter-4_langages-5C6BC0" alt="Tree-sitter">
  <img src="https://img.shields.io/badge/CycloneDX-1.6_CBOM-0A7EA4" alt="CycloneDX">
  <img src="https://img.shields.io/badge/Docker-sans_réseau-2496ED?logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/GitHub_Actions-contrôle_de_PR-2088FF?logo=githubactions&logoColor=white" alt="GitHub Actions">
  <img src="https://img.shields.io/badge/SARIF-2.1.0-6E56CF" alt="SARIF">
</p>

<p align="center">
  <a href="https://github.com/aziz3r/cbom-scan/actions/workflows/ci.yml">
    <img src="https://github.com/aziz3r/cbom-scan/actions/workflows/ci.yml/badge.svg" alt="Intégration continue">
  </a>
  <img src="https://img.shields.io/badge/tests-810-success" alt="810 tests">
  <img src="https://img.shields.io/badge/couverture-93%25-success" alt="Couverture 93 %">
  <img src="https://img.shields.io/badge/règles-42-informational" alt="42 règles">
  <img src="https://img.shields.io/badge/licence-Apache--2.0-blue" alt="Licence Apache 2.0">
</p>

<p align="center">
  <a href="docs/rapport/cbom-scan-rapport.pdf"><strong>📄 Rapport complet (PDF, 54 pages)</strong></a> ·
  <a href="docs/media/demo.mp4"><strong>Vidéo de démonstration</strong></a> ·
  <a href="docs/rules.md">Règles</a> ·
  <a href="docs/threat-model.md">Modèle de menace</a>
</p>

---

## Le rapport complet

<table>
<tr>
<td width="220"><a href="docs/rapport/cbom-scan-rapport.pdf"><img src="docs/captures/couverture-rapport.jpg" width="200" alt="Couverture du rapport"></a></td>
<td>

**📄 [Lire le rapport (PDF, 54 pages)](docs/rapport/cbom-scan-rapport.pdf)**

35 figures et captures, écrites pour être comprises sans connaître le projet :

- contexte, menace quantique et notions de base ;
- cahier des charges et état de l'art ;
- fonctionnement détaillé : lecture, exécution, jugement, sorties ;
- mode d'emploi et scénarios commentés ;
- sécurité, tests, mesures et limites.

</td>
</tr>
</table>

## La démo en une minute

**▶ [Regarder la vidéo](docs/media/demo.mp4)** — enregistrée sur l'outil réel : lecture d'un projet vulnérable, exécution des tests dans un conteneur, puis interface web locale, commentaire de Pull Request et CBOM.

![Démonstration](docs/media/demo.gif)

<table>
<tr>
<td width="50%"><img src="docs/captures/terminal-lecture.jpg" alt="Lecture d'un projet vulnérable"></td>
<td width="50%"><img src="docs/captures/terminal-execution.jpg" alt="Résultats avec exécution des tests"></td>
</tr>
<tr>
<td><b>Lire le code</b><br><sub>Algorithme, paramètres, usage, gravité et recommandation, avec deux scores séparés : l'hygiène d'aujourd'hui et la préparation post-quantique.</sub></td>
<td><b>Exécuter les tests</b><br><sub>La preuve de chaque résultat : observé, ligne exécutée, atteint avec des valeurs inventées. Le nonce réutilisé n'est visible qu'ainsi.</sub></td>
</tr>
<tr>
<td><img src="docs/captures/interface-scores.jpg" alt="Interface web locale"></td>
<td><img src="docs/captures/commentaire-pr.jpg" alt="Commentaire de Pull Request"></td>
</tr>
<tr>
<td><b>Interface locale</b><br><sub>Le même résultat dans le navigateur, sans qu'aucun fichier quitte la machine.</sub></td>
<td><b>Contrôle de Pull Request</b><br><sub>Un commentaire unique, mis à jour à chaque envoi, qui ne bloque que les problèmes nouveaux.</sub></td>
</tr>
</table>

## Pourquoi c'est intéressant

Un projet utilise de la cryptographie à des endroits que personne n'a listés. Or on ne peut ni corriger un algorithme faible ni préparer la migration post-quantique sans savoir où il se trouve. Quatre difficultés rendent l'exercice moins simple qu'une recherche de texte :

- **Le nom de l'algorithme n'est pas toujours écrit.** `hashlib.new(ALGORITHME, …)` ne dit rien à la lecture. L'outil exécute les tests et observe ce qui est réellement appelé.
- **Les tests ne parcourent pas tout.** Une branche réservée aux anciens clients reste invisible à l'exécution. La lecture la trouve, et l'outil tente ensuite de l'atteindre avec des valeurs inventées.
- **Un même algorithme n'a pas toujours la même gravité.** MD5 pour un mot de passe, comme empreinte d'identification ou avec `usedforsecurity=False` ne se jugent pas pareil.
- **« Aucune alerte » ne veut pas dire « sûr ».** Le verdict a trois niveaux, et ce que l'outil n'a pas pu voir est écrit dans le rapport.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img src="docs/architecture.svg" alt="Architecture : des fichiers au verdict">
</picture>

## Le parcours d'une commande

```bash
cbom-scan mon-projet
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/parcours-dark.svg">
  <img src="docs/parcours.svg" alt="Les six étapes d'une analyse">
</picture>

## Ce qu'il détecte

| Famille | Exemples | Gravité |
|---|---|---|
| Hachages cassés | MD2, MD4, MD5, SHA-1 | critique, ou moyenne selon l'usage |
| Mots de passe | hachage rapide, PBKDF2 avec trop peu d'itérations | critique, élevée |
| Chiffrement | DES, 3DES, RC4, Blowfish, mode ECB | critique à moyenne |
| Emploi d'un bon algorithme | **nonce réutilisé**, clé écrite en dur, aléa non cryptographique | critique, élevée |
| Tailles de clés | RSA, DSA, DH trop courts | critique |
| TLS | versions obsolètes, vérification de certificat désactivée | critique |
| Jetons | JWT non signé ou non vérifié | critique |
| Quantique | RSA, ECDSA, ECDH, EdDSA, X25519 | attention (bloquant avec `--strict-pqc`) |
| Post-quantique | ML-KEM, ML-DSA, SLH-DSA, schémas hybrides | conforme |

Les 42 règles, leur ordre et leur référence : [docs/rules.md](docs/rules.md).

### Ce qui est lu

| Contenu | Méthode | Fiabilité |
|---|---|---|
| Python, JavaScript, TypeScript, Java (et notebooks, Vue, Svelte) | arbre syntaxique, imports et constantes suivis entre fichiers | la meilleure |
| Shell, `RUN` des Dockerfile, SQL | commandes et appels de fonctions | bonne sur les formes courantes |
| Certificats, clés, configurations TLS | format du fichier | bonne |
| AWS, Azure, Google KMS, PKCS#11 (Python) | appels reconnus | l'algorithme demandé, pas la configuration du fournisseur |
| Programmes compilés | symboles et constantes connus | indice, jamais bloquant |
| Kotlin, Go, Rust, C/C++, C#, Ruby, PHP, Swift et autres | recherche de noms | indice, jamais bloquant |

Bibliothèques reconnues :

| Langage | Bibliothèques |
|---|---|
| Python | `hashlib`, `hmac`, `ssl`, `cryptography`, PyCryptodome, pyOpenSSL, PyJWT, python-jose, `requests`, `httpx`, bcrypt, argon2 |
| JavaScript, TypeScript | `crypto` de Node, Web Crypto, `jsonwebtoken`, CryptoJS, bcrypt, argon2 |
| Java | JCA/JCE, commons-codec, Guava |

## Sous le capot

<details>
<summary><b>Lire sans se laisser tromper par les noms</b></summary>

L'outil construit l'arbre syntaxique du fichier, puis résout les portées, les alias d'import et les constantes, y compris d'un fichier à l'autre. Un `md5` dans un commentaire n'est pas compté ; `h = hashlib.md5; h(x)` l'est. Quand une valeur ne peut pas être déterminée, il écrit « inconnu » au lieu de deviner, et un actif inconnu n'est jamais déclaré conforme.
</details>

<details>
<summary><b>Exécuter sans mettre la machine en danger</b></summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/execution-dark.svg">
  <img src="docs/execution.svg" alt="Exécution isolée des tests">
</picture>

Les mouchards n'enregistrent que des noms d'algorithmes, des paramètres et des lignes. Le nonce réutilisé est détecté en comparant des empreintes salées gardées en mémoire, jamais écrites.
</details>

<details>
<summary><b>Atteindre les branches que les tests ignorent</b></summary>

Pour une ligne cryptographique jamais exécutée, la fonction qui la contient est appelée avec des valeurs tirées du code : constantes comparées, attributs et clés consultés, variables d'environnement, clés jetables. Ce qui est découvert seulement ainsi reste « à vérifier » (`GN002`) : une valeur inventée peut ne jamais se produire.
</details>

<details>
<summary><b>Une base qui apprend, sans pouvoir mentir contre vous</b></summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/base-apprise-dark.svg">
  <img src="docs/base-apprise.svg" alt="Cycle de vie d'une entrée apprise">
</picture>

Si une bibliothèque inconnue appelle MD5 pendant les tests, `cbom-learned.yml` retient la fonction. Les lectures suivantes la signalent, même sans exécution.
</details>

<details>
<summary><b>Juger : des faits d'un côté, une politique lisible de l'autre</b></summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/verdict-dark.svg">
  <img src="docs/verdict.svg" alt="Décision du verdict">
</picture>

Deux scores, jamais mélangés : l'hygiène (on part de 100 et on ne fait que retirer) et la part des usages à clé publique déjà post-quantiques. La priorité de migration suit l'inégalité de Mosca. Détail dans [docs/scoring.md](docs/scoring.md).
</details>

<details>
<summary><b>Bloquer une PR sans punir la dette existante</b></summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pull-request-dark.svg">
  <img src="docs/pull-request.svg" alt="Contrôle d'une Pull Request">
</picture>
</details>

## Tout essayer en quelques commandes

```bash
git clone https://github.com/aziz3r/cbom-scan.git && cd cbom-scan
```

```bash
python3.12 -m venv .venv && .venv/bin/pip install -e '.[dev,demo]'
```

```bash
.venv/bin/cbom-scan examples/vulnerable --static-only
```

```bash
.venv/bin/cbom-scan examples/execution
```

```bash
.venv/bin/cbom-scan --serve examples
```

La dernière commande ouvre l'interface sur **<http://127.0.0.1:8765>**. Docker n'est nécessaire que pour l'exécution des tests.

| Exemple | Ce qu'il montre | Verdict |
|---|---|---|
| [`vulnerable`](examples/vulnerable) | MD5 sur des mots de passe, RSA-1024, ECDSA | bloqué (hygiène 49, PQC 0) |
| [`transition`](examples/transition) | Argon2id, RSA-3072, ECDSA | passe avec alertes (100, PQC 0) |
| [`pqc`](examples/pqc) | Argon2id, X25519 + ML-KEM-768, ML-DSA-65 | passe (100, PQC 100) |
| [`execution`](examples/execution) | algorithme choisi par un réglage, branche non testée, nonce réutilisé | bloqué |

## Mode d'emploi

```bash
cbom-scan mon-projet --static-only --sarif cbom.sarif --html rapport.html
```

```bash
cbom-scan mon-projet --tls api.exemple.fr:443
```

N'utilisez `--tls` que sur des serveurs que vous possédez ou êtes autorisé à tester.

<details>
<summary><b>Toutes les options</b></summary>

| Option | Effet |
|---|---|
| `--static-only` | Ne rien exécuter |
| `--execute CMD` | Commande à exécuter (`pytest` ou `npm test` détectés par défaut) |
| `--sandbox IMAGE` / `--no-sandbox` | Image Docker à utiliser / exécuter sur la machine |
| `--execute-timeout S` | Durée maximale de l'exécution (900 s) |
| `--no-explore`, `--explore-seconds S` | Appels des fonctions non testées (60 s) |
| `--learned F`, `--no-learn` | Base apprise à utiliser / ne pas l'enrichir |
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
| `--serve`, `--port N` | Interface web locale |

| Code de sortie | Signification |
|--:|---|
| 0 | Validé, ou validé avec réserves |
| 1 | Bloqué par la politique |
| 2 | Analyse impossible |
</details>

<details>
<summary><b>Protéger un dépôt GitHub</b></summary>

1. Copiez [`docs/workflows/cbom-gate.yml`](docs/workflows/cbom-gate.yml) dans `.github/workflows/` et remplacez `REF` par un SHA de commit.
2. Rendez le job obligatoire dans la protection de branche, sinon un échec n'empêche pas la fusion.

Les entrées `execute` et `test-command` règlent l'exécution. Pour une PR venant d'un fork, le jeton est en lecture seule : le commentaire échoue sans bloquer l'analyse.
</details>

<details>
<summary><b>Accepter une exception</b></summary>

Sur la ligne signalée ou la ligne de commentaire au-dessus (`#` ou `//`) :

```python
# cbom-scan: ignore[CR001] reason="clé de cache" until=2027-06-30
digest = hashlib.md5(payload).hexdigest()
```

La raison est obligatoire, et les exceptions actives restent listées dans les rapports.
</details>

<details>
<summary><b>Observer à part, avec Node ou Java</b></summary>

```bash
cbom-trace -o runtime.json -- pytest -q
```

| Langage | Mécanisme | Limite |
|---|---|---|
| Python | crochets chargés au démarrage | un nom importé avant eux n'est pas vu |
| Node | `NODE_OPTIONS=--require` | pas le navigateur |
| Java | Flight Recorder (21+) et agent (24+) | avant Java 24, ni mode ni taille de clé |

La préparation automatique de l'image ne concerne que Python : pour Node et Java, fournissez la vôtre avec `--sandbox`.
</details>

<details>
<summary><b>Dans un conteneur</b></summary>

```bash
docker build -t cbom-scan .
```

```bash
docker run --rm --network none -v "$PWD/examples/pqc:/src:ro" cbom-scan /src --no-cbom
```
</details>

## Ce que l'outil vaut

Méthodes, commandes et réserves complètes dans [benchmarks/REVIEW.md](benchmarks/REVIEW.md).

| Mesure | Résultat |
|---|---|
| Corpus annoté de 72 détections | précision 100 %, rappel 93,1 % |
| Rappel face à un détecteur par motifs | Python 98,5 % (8 dépôts) · JS et Java 99,8 % (4 dépôts) |
| **Usages de CBOMkit retrouvés, après correction des oublis** | **Python 23 sur 36 · Java 16 sur 19** |
| 90 alertes relues | 90 faits exacts, 3 gravités discutables |
| Tests de PyJWT avec et sans observation | identiques : 473 réussis, 4 ignorés |
| Lignes non testées rattrapées sur PyJWT | 4 sur 7, puis 2 sur 4 |
| Django (2 943 fichiers Python), lecture seule | 12 à 24 s selon la charge |

**Pourquoi deux rappels si différents.** Un détecteur par motifs ne mesure que les motifs qu'il connaît : il a donné 99 % alors que l'outil ignorait des clés RSA reconstruites à partir de leurs nombres. La comparaison avec un autre outil l'a révélé. Aucun de ces deux chiffres n'est celui de votre projet.

## Ce qui empêche le projet de se dégrader

```bash
.venv/bin/ruff check . && .venv/bin/mypy && .venv/bin/coverage run -m pytest -q && .venv/bin/coverage report
```

| Ce qui est vérifié | Pourquoi ça compte |
|---|---|
| Chaque règle est déclenchée par un cas réel | une règle jamais testée est du code mort |
| Huit écritures du même appel donnent le même verdict | l'analyse ne dépend pas du style |
| Des textes aléatoires et des fichiers pièges ne bloquent pas l'outil | un dépôt hostile ne doit pas immobiliser la CI |
| Une observation falsifiée n'efface aucune alerte bloquante | le programme observé peut mentir |
| Les tests exécutés dans le conteneur n'atteignent ni le réseau ni la machine | on lance du code inconnu |
| Aucune clé privée n'apparaît dans une sortie | l'inventaire ne doit pas devenir une fuite |
| Le CBOM passe la validation du schéma officiel | sinon d'autres outils ne peuvent pas le lire |

La CI rejoue le tout sur Python 3.11, 3.12 et 3.13, avec Java et Node, et construit l'image Docker. Les schémas sont eux aussi générés et vérifiés : `python docs/schemas/generer.py` refuse un texte qui déborde.

## Structure du dépôt

```
src/cbomscan/
  analyzers/    Python, JavaScript/TypeScript, Java, shell, SQL, certificats, TLS,
                clés en dur, services de clés, programmes compilés, recherche de noms
  runtime/      préparation, exécution, mouchards, fusion avec la lecture
  reporters/    terminal, CBOM, SARIF, Markdown, HTML
  data/         rules.yaml, algorithms.yaml, report.html
  scanner.py    policy.py    scoring.py    baseline.py    learned.py    server.py    cli.py
tests/          810 tests
benchmarks/     corpus annoté, détecteurs de référence, comparaison avec CBOMkit, mesures
examples/       vulnerable, transition, pqc, execution
docs/           rapport PDF, vidéo, captures, schémas, règles, scores, modèle de menace
scripts/        contrôle de PR, démonstration, génération du rapport et de la vidéo
.github/        intégration continue
```

## Choses apprises en chemin

- **Un corpus écrit par l'auteur de l'outil rassure à tort.** Tous les exemples JavaScript et Java passaient ; sur de vrais dépôts, le rappel initial était de **5 %**.
- **Ignorer un dossier sur son seul nom est un trou de sécurité.** `build/` et `dist/` n'étaient jamais lus : du code pouvait échapper au contrôle et le projet être « validé ».
- **Une preuve venant du programme observé ne doit rien effacer.** Une taille de clé observée sur une ligne voisine pouvait supprimer une alerte RSA-1024.
- **Un observateur peut s'observer lui-même.** Le mouchard calculait des empreintes BLAKE2b pour détecter les nonces réutilisés, et les rapportait comme des usages du programme.
- **L'exécution symbolique n'est pas magique.** CrossHair réussissait des branches fabriquées, mais aucune des six lignes visées sur du vrai code cryptographique.
- **Un bon taux ne mesure que la question posée.** 99 % de rappel face à mes motifs, beaucoup moins face à un autre outil.

## Limites assumées

- **Aucun outil de ce type ne prouve qu'un projet est sûr.** L'exécution ne voit que les chemins parcourus, la lecture ne voit pas ce qui se décide à l'exécution.
- **On ne reconnaît que ce qu'on connaît.** Une bibliothèque inconnue jamais exécutée, ou un chiffrement fait maison, peut passer inaperçu.
- **L'exécution automatique, le suivi des lignes, la base apprise, les clés en dur et le nonce réutilisé ne concernent que Python.**
- **Un conteneur n'est pas une frontière parfaite**, et la préparation de l'image utilise le réseau. Pour un code inconnu : `--static-only`.
- **La gestion des clés** (stockage, rotation) et les canaux auxiliaires ne sont pas analysés.
- **Aucune évaluation indépendante** n'a été faite, et les dépôts mesurés sont surtout des bibliothèques.

## Documentation

| Document | Contenu |
|---|---|
| **[docs/rapport/cbom-scan-rapport.pdf](docs/rapport/cbom-scan-rapport.pdf)** | Le rapport complet : contexte, conception, fonctionnement, mode d'emploi, mesures, limites |
| [docs/rules.md](docs/rules.md) | Les 42 règles, générées à partir de la politique appliquée |
| [docs/scoring.md](docs/scoring.md) | Les deux scores et la priorité de migration |
| [docs/threat-model.md](docs/threat-model.md) | Ce que l'outil protège, et ce qu'il ne protège pas |
| [benchmarks/REVIEW.md](benchmarks/REVIEW.md) · [RESULTS.md](benchmarks/RESULTS.md) | Qualité et performances |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) | Contribuer, signaler, suivre |

## Licence

[Apache-2.0](LICENSE).
