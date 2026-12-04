# Journal des changements

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).

## 1.1.0

### Corrigé
- **Performance** : l'analyse est linéaire sur des entrées conçues pour la ralentir.
  Des appels imbriqués étaient cubiques, des milliers d'affectations dans une même
  fonction étaient quadratiques (40 000 affectations : plus de 2 minutes avant,
  3,8 s maintenant). Au-delà de 1 000 niveaux d'imbrication, le fichier est signalé
  comme non analysable au lieu d'être traité.
- `ffdhe2048` et les groupes voisins sont classés Diffie-Hellman, non courbe elliptique.
- Un `HMAC` de PyCryptodome au hachage inconnu n'est plus déclaré conforme.
- La règle `CR010` (mot de passe haché trop vite) ne se déclenche plus dans une
  fonction qui implémente une dérivation de clé (bcrypt, PBKDF2…).
- `sha1().digest_size` (lecture d'une propriété) n'est plus signalé comme dangereux.
- `SHA-512/256` et `SHA-512/224` sont reconnus sous leur vrai nom.
- SHA-1 dans le `CertID` d'OCSP est classé `RV007` (moyenne, non bloquante) ; HOTP et
  TOTP sont analysés comme des HMAC.
- Les avertissements de dépréciation de la bibliothèque `cryptography` ne polluent
  plus la sortie d'erreur.

### Ajouté
- Détections : clés publiques (`X25519PublicKey`, `Ed25519PublicKey`, ML-DSA…),
  `hashlib.file_digest`, `ciphers.base.Cipher`, SM4 et SEED, `HMAC.HMAC` et `HKDF`
  de PyCryptodome, `dsa.generate_parameters`, constantes TLS importées directement
  ou sous un alias, API historiques de pyOpenSSL.
- Règle `RV007` : MD5 ou SHA-1 utilisé comme empreinte d'identification.
- Interface web locale : `cbom-scan --serve DOSSIER`.
- Benchmarks sur huit dépôts, et mesure du rappel contre un détecteur de référence
  indépendant (`benchmarks/oracle_recall.py`).
- Tests métamorphiques, tests de propriétés (Hypothesis), tests de performance et
  verdicts figés pour chaque API reconnue : 424 tests, couverture de 95 %.
- Contrôles de qualité en CI : `ruff`, `mypy --strict`, seuil de couverture de 90 %.

### Changé
- `models.Severity`, `Classical` et `Quantum` sont des `StrEnum`.

## 1.0.0

Première version : analyse Python par Tree-sitter, certificats et clés, inspection TLS,
CBOM CycloneDX 1.6, deux scores, contrôle de Pull Request, GitHub Action, Docker.
