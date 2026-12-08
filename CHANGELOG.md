# Journal des changements

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).

## Non publié

### Corrigé
- Oublis trouvés en comparant avec CBOMkit : clés reconstruites à partir de leurs nombres
  (`RSAPublicNumbers`…), `aes_key_wrap`, `new SecretKeySpec` en AES et HMAC, et algorithme Java
  transmis à travers des méthodes de la même classe.
- **Une observation à l'exécution pouvait effacer une alerte bloquante** (`--runtime`) :
  par exemple une clé RSA-1024 écrite dans le code, si une autre taille était observée
  sur une ligne voisine.

### Ajouté
- **Lecture et exécution par défaut** : les tests sont détectés et lancés dans un
  conteneur sans réseau, préparé automatiquement pour Python.
- **Preuve de chaque résultat** : observé, ligne exécutée, jamais exécuté, lu seulement.
- **Lignes non testées** : les fonctions qui les contiennent sont appelées avec des valeurs
  inventées, dans le conteneur seulement. Découvertes « à vérifier » (`GN002`), jamais
  bloquantes. Options `--no-explore` et `--explore-seconds`.
- **Base apprise** (`cbom-learned.yml`) : les algorithmes révélés par l'exécution sont
  retenus et signalés ensuite (`GN003`, non bloquant tant qu'il n'est pas confirmé).
- **Scripts shell, Dockerfile et SQL** analysés (commandes et appels de fonctions).
- **Clés écrites en dur** (`CR019`, `RV009` dans les tests) et **nonce répété** observé à
  l'exécution (`CR018`), en Python. Ces règles peuvent faire apparaître de nouvelles alertes
  bloquantes sur un projet existant.
- Appels à AWS, Azure, Google KMS et PKCS#11 (Python) ; signatures dans les programmes
  compilés (`GN004`, non bloquant).
- Options `--execute`, `--static-only`, `--sandbox`, `--no-sandbox`, `--execute-timeout` ;
  entrées `execute` et `test-command` de l'action GitHub.

### Changé
- **`cbom-scan` exécute désormais le code du projet** (dans un conteneur). Pour retrouver
  l'ancien comportement : `--static-only`, ou `execute: "false"` dans l'action.
- Sans exécution réussie, ou avec un usage jamais exécuté, le verdict est « avec réserves »
  (bloquant avec `--fail-on-incomplete`).
- **Recherche textuelle dans les langages non analysés** (règle `GN001`) : les noms
  d'algorithmes risqués sont signalés « à vérifier », sans bloquer ni compter dans les scores.
- Les fichiers `.h`, `.hpp`, `.cc`, `.cxx`, `.mm`, `.kts`, Groovy, Perl, Lua, Elixir et
  PowerShell sont désormais comptés comme non analysés. **Ils étaient invisibles** : un
  projet qui en contient peut passer de « validé » à « validé avec réserves » (et être
  bloqué avec `--fail-on-incomplete`).

## 1.3.0

### Ajouté
- **Analyse dynamique** : `cbom-trace` (Python, Node, Java) et `cbom-scan --runtime`.
- **Suivi entre fichiers** : constantes, réexports, imports relatifs, paquet qui
  s'importe lui-même, arguments des appelants (Python).
- **Inventaire des bibliothèques cryptographiques** déclarées, dans les rapports et le CBOM.
- Notebooks, Vue, Svelte, scripts sans extension ; clés privées écrites dans le code ;
  directives TLS des fichiers de configuration.

### Corrigé
- **Un dossier nommé `build`, `dist` ou `venv` n'était jamais lu**, sans le signaler :
  du code pouvait échapper au contrôle et le projet être « validé ».
- Les fichiers minifiés sont analysés.

- Java : mode et taille de clé relevés à l'exécution (Java 24+).
- Analyse en parallèle des grands projets (`--jobs`) : Django en 12 s avec un processeur
  disponible, sans gain sur une machine saturée.

### Changé
- Taille maximale d'un fichier : 5 Mo (`max_file_mb`).

## 1.2.0

### Ajouté
- **JavaScript, TypeScript et Java** : `crypto` de Node, Web Crypto, options TLS,
  `jsonwebtoken`, CryptoJS ; JCA/JCE, TrustManager et HostnameVerifier permissifs,
  commons-codec, Guava.
- **Appels détournés (Python)** : `getattr`, `importlib`, `__import__`, dictionnaire de
  fonctions, `self.x`, fonction passée en paramètre, `exec` d'une chaîne constante.
- **Objets (Python)** : instances `PyJWT()`, `requests.Session()`, `httpx.Client()`,
  paramètres annotés et fixtures pytest typées.
- **Zones aveugles** : code construit à l'exécution et bibliothèques non prises en
  charge sont listés au lieu d'être ignorés.
- **Verdict à trois niveaux** : bloqué, validé avec réserves, validé ; option
  `--fail-on-incomplete` (aussi dans la configuration et l'action).
- Règle `RV008` : MD5 ou SHA-1 transmis comme paramètre (moyenne, non bloquante).
- Exceptions en ligne avec `//` et `/* */`.

### Corrigé
- Un dictionnaire d'options modifié après sa déclaration n'est plus tenu pour connu.
- **3DES, Blowfish, CAST5 ou IDEA en mode ECB étaient classés « élevée »** au lieu de
  « critique », la règle du chiffrement déprécié passant avant celle du mode.
- JavaScript : `CryptoJS` global, API progressive, variantes de SHA3, clé dérivée d'un
  mot de passe avec MD5.
- Java : classes du même paquet, `DigestUtils.getXxxDigest()`, `shake128_256`.
- Une bibliothèque non analysée compte pour une zone aveugle, non une par fichier ;
  une bibliothèque qui s'importe elle-même n'en produit plus.

### Mesures
- Rappel Python sur 8 dépôts réels : 93,7 % → 98,5 % (PyJWT : 13 % → 99 %).
- 564 tests, couverture 94 %.
- L'analyse Python de Django prend environ 20 % de temps de calcul en plus.
- JavaScript et Java sur 4 bibliothèques réelles : rappel de 5 % à 70,7 % après
  corrections (99 à 100 % sur trois d'entre elles). TypeScript non mesuré.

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
