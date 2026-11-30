# Les deux scores

Un score unique mélangerait deux questions différentes. **Aucun score ne bloque
une Pull Request**, sauf si vous fixez `--min-score`. Ce sont les règles qui
bloquent. Les scores sont des indicateurs propres à ce projet, sans valeur
normative.

## Hygiène actuelle

Elle part de 100 et ne fait **que retirer** des points : des centaines de SHA-256
ne compensent pas un MD5.

| Gravité | Pénalité |
|---|--:|
| Critique | 25 |
| Élevée | 15 |
| Moyenne | 7 |
| À vérifier | 2 |
| Attention PQC, info, conforme | 0 |

1. Pour une même règle, la première occurrence compte en entier, les suivantes pour 20 %.
2. Une règle ne retire jamais plus de deux fois son poids.
3. Plafond : **49** s'il reste une alerte critique, **79** s'il reste une alerte élevée.
4. Aucun actif détecté : **non évaluable**, et non 100.
5. Les alertes couvertes par une exception sont ignorées (elles restent visibles dans les rapports).

Le score d'hygiène porte sur tout le dépôt, dette existante comprise, même avec
une baseline.

## Préparation post-quantique

```
score = partie entière de (100 × poids des usages résistants ou hybrides / poids de tous les usages à clé publique)
```

| Usage | Poids | Raison |
|---|--:|---|
| Établissement de clé, chiffrement | 3 | exposés à la collecte pour déchiffrement futur |
| Signature, usage inconnu | 2 | |
| Signature de certificat | 1 | |

Le chiffrement symétrique et le hachage sont **exclus** : ils ne doivent pas
masquer une dépendance à RSA. Sans usage à clé publique, le score est non
évaluable.

Limite : le score compte des **occurrences dans le code**, pas des flux de
données. Une clé utilisée sur trois lignes peut compter plusieurs fois. Lisez-le
comme une tendance.

## Priorité de migration (inégalité de Mosca)

Soit X la durée pendant laquelle les données doivent rester secrètes, Y la durée
de la migration et Z le nombre d'années avant un ordinateur quantique capable
d'attaquer vos clés. Si **X + Y > Z**, il est déjà tard.

- établissement de clé ou chiffrement : `urgente` si X + Y > Z, sinon `normale` ;
- signature : `normale`, car le risque de collecte pour déchiffrement futur ne la concerne pas ;
- usage inconnu : `haute` si X + Y > Z ;
- sans `data_lifetime_years` : `haute` pour la confidentialité, `normale` pour le reste.

**Z est une hypothèse de votre organisation.** Personne ne connaît cette date.
Les signatures à longue durée de vie (racines de confiance, micrologiciels)
méritent une analyse à part que cet outil ne fait pas.
