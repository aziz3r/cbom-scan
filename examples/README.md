# Dépôts de démonstration

> `vulnerable/` contient volontairement de la cryptographie faible. Ne la copiez pas.

| Dossier | Ce qu'il montre | Résultat attendu |
|---|---|---|
| `vulnerable/` | MD5 sur des mots de passe, RSA-1024, ECDSA | Bloqué |
| `transition/` | Argon2id, RSA-3072, ECDSA | Passe, avec des alertes quantiques |
| `pqc/` | Argon2id, X25519 + ML-KEM-768, ML-DSA-65 | Passe |

Les trois versions s'exécutent réellement (voir `tests/test_examples.py`).
Elles illustrent la détection : ce ne sont pas des bibliothèques de production.
