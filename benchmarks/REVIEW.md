# Mesures de qualité

Les relectures n'ont pas été faites par une personne indépendante du développement. Les
dépôts observés sont surtout des bibliothèques, et des corrections ont été écrites après
lecture des erreurs : ces chiffres ne se transposent pas à un projet quelconque.

## Corpus annoté

```bash
python benchmarks/evaluate_corpus.py
```

| Périmètre | Attendues | Précision | Rappel |
|---|--:|--:|--:|
| Hors cas difficiles | 60 | 100 % | 100 % |
| Corpus complet | 72 | 100 % | 93,1 % |

## Rappel face à un détecteur par motifs

`oracle_recall.py` et `oracle_polyglot.py` cherchent des motifs d'appels sans utiliser
l'outil. Ils ne mesurent que les motifs qu'ils connaissent.

| Langages | Dépôts | Références | Retrouvées |
|---|--:|--:|--:|
| Python | 8 | 3 127 | 98,5 % |
| JavaScript et Java | 4 | 461 | 99,8 % |

## Comparaison avec CBOMkit

```bash
python benchmarks/compare_cbomkit.py --ours a.json --theirs b.json --root projet --skip-tests
```

Image `ghcr.io/cbomkit/cbomkit-action@sha256:349cd454bd574ff3011c535bf445328e49031f3f09dfb7285c8a0753a77b32aa`,
7 projets Python et 2 Java, fichiers de test exclus. Java sans compilation préalable, ce
qui désavantage CBOMkit ; il a échoué sur Django.

| Usages de CBOMkit retrouvés | Avant correction | Après |
|---|--:|--:|
| Python (36) | 8 | 23 |
| Java (19) | 0 | 16 |

Sur les 16 écarts restants : 11 sont des erreurs de CBOMkit (courbes annoncées sur une
génération ML-KEM), 4 des différences de présentation, 1 un oubli. Les usages signalés
par `cbom-scan` seul n'ont pas été relus.

## Précision

90 alertes tirées au hasard (version 1.3.0) : le fait annoncé est exact dans les 90 cas,
3 gravités sont contestables (SHA-1 imposé par le format de Git).

## Exécution

- Suite de tests de PyJWT : résultats identiques avec et sans observation (473 réussis,
  4 ignorés).
- Lignes non testées atteintes par des valeurs inventées, sur PyJWT en ne lançant qu'un
  fichier de tests : 4 sur 7, puis 2 sur 4. Échantillon très petit.
- CrossHair (exécution symbolique) a été essayé et écarté : aucune des 6 lignes visées.

## Autres contenus

| Contenu | Essai |
|---|---|
| Shell | 56 scripts, 21 signalements, 12 relus exacts |
| SQL | un seul fichier disponible, non mesuré |
| Clés en dur | 398 fichiers de bibliothèques ; signalements uniquement dans leurs tests |
| Programmes compilés | `libcrypto` signalée ; `ls`, `cat`, `git` non ; AES non reconnu sur arm64 |
| Services de clés, nonce répété | exemples seulement |
| Recherche de noms (`GN001`) | environ 60 signalements relus sur du Ruby, Perl, C et Rust : 1 faux |

Les oublis de ces contenus n'ont pas été mesurés.
