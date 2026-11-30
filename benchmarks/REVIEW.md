# Évaluation de la qualité

## Corpus annoté

```bash
python benchmarks/evaluate_corpus.py
```

| Périmètre | Détections attendues | Précision | Rappel |
|---|--:|--:|--:|
| Hors cas difficiles | 40 | 100 % | 100 % |
| Corpus complet | 47 | 100 % | 85,1 % |

**Ces chiffres sont optimistes.** Le corpus et le détecteur ont le même auteur : il
sert à détecter les régressions, pas à prouver la qualité sur du code inconnu. Le
corpus ne mesure que l'identification `(ligne, algorithme)`, pas la gravité.

Les 7 détections manquées (`corpus/06_hard_cases.py`) sont des limites connues :
`getattr`, `importlib`, `__import__`, `exec`, fonction rangée dans un
dictionnaire, dans un attribut d'instance ou passée en paramètre.

## Relecture sur des dépôts réels

Relecture faite par l'assistant IA qui a développé l'outil, ligne par ligne sur
l'extrait signalé. **Elle n'est pas indépendante** : à refaire par une personne
avant de citer ces chiffres.

### Échantillon aléatoire

60 alertes tirées au hasard (graine 2026) parmi les alertes issues du code des
quatre dépôts, avant correction du bug ci-dessous. L'échantillon est dominé par
les tests de PyCryptodome, qui produisent la majorité des alertes.

- 58 correctes sur l'algorithme et sur le caractère résolu ou non ;
- 1 **bug** : `HMAC.new(..., digestmod=variable)` était déclaré conforme alors que
  le hachage est inconnu. Corrigé, avec un test de non-régression ;
- 1 imprécision toujours présente : `SHA512.new(truncate="256")` est nommé
  `SHA-512` au lieu de `SHA-512/256`.

### Alertes critiques et élevées

Ont été relues : toutes celles du code de python-jose, PyJWT et Paramiko, et 30
tirées au hasard parmi celles de PyCryptodome (graine 7). L'algorithme annoncé
était bien présent sur les lignes relues. **Présent ne veut pas dire dangereux** :

| Constat | Exemple |
|---|---|
| La plupart sont des tests qui exercent volontairement des algorithmes anciens ou des clés faibles | `RSA.generate(1024)` dans les tests |
| SHA-1 appelé seulement pour connaître sa taille, signalé critique | `paramiko/hostkeys.py`, `sha1().digest_size` |
| MD5 utilisé comme empreinte d'identification, signalé critique | `paramiko/pkey.py` |
| Test qui vérifie le décodage sans signature | PyJWT, `verify_signature: False` |

### Une heuristique prise en défaut

`CR010` (mot de passe haché avec une fonction rapide) a produit 4 alertes sur du
code non lié à MD5 ou SHA-1 dans PyCryptodome (`Protocol/KDF.py` et
`PublicKey/_openssh.py`). **Les 4 sont des faux positifs** : le hachage rapide y
est une étape d'une construction légitime (bcrypt, lecture de clés OpenSSH). La
règle se fonde sur les noms de variables. Elle reste bloquante parce qu'un
`sha256(password)` isolé est une vraie faute ; une exception justifiée permet de
lever l'alerte.

## Ce qui n'a pas été mesuré

- le **rappel sur des dépôts réels** : il faudrait inventorier à la main toute leur cryptographie ;
- la précision des alertes sur les certificats et les clés des dépôts ;
- une comparaison avec [CBOMkit](https://github.com/cbomkit/cbomkit).
