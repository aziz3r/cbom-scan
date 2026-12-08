# Journal des changements

## 1.4.0

### Ajouté
- Exécution des tests par défaut, dans un conteneur sans réseau, avec la preuve de chaque
  résultat. Options `--static-only`, `--execute`, `--sandbox`, `--no-sandbox`.
- Appels des fonctions non testées avec des valeurs inventées (`GN002`).
- Base apprise `cbom-learned.yml` (`GN003`).
- Scripts shell, Dockerfile et SQL ; clés écrites en dur (`CR019`, `RV009`) ; nonce répété
  (`CR018`) ; AWS, Azure, Google KMS et PKCS#11 ; programmes compilés (`GN004`).
- Recherche de noms dans les langages non analysés (`GN001`).

### Changé
- `cbom-scan` exécute désormais le code du projet. `--static-only`, ou `execute: "false"`
  dans l'action, revient à la lecture seule.
- Sans exécution réussie, le verdict est « avec réserves ».
- `CR018` et `CR019` peuvent bloquer un projet qui passait.

### Corrigé
- Une observation à l'exécution pouvait effacer une alerte bloquante.
- Le mouchard rapportait ses propres empreintes BLAKE2b comme des usages du programme.
- L'interface web affichait le chemin complet du dossier analysé.
- Clés reconstruites à partir de leurs nombres, `aes_key_wrap`, `SecretKeySpec` et
  algorithmes Java transmis entre méthodes n'étaient pas détectés.
- Les fichiers `.h`, `.cc`, Lua, PowerShell et quelques autres n'étaient pas signalés.

## 1.3.0

### Ajouté
- Analyse dynamique `cbom-trace` (Python, Node, Java) et `cbom-scan --runtime`.
- Suivi des constantes entre fichiers, inventaire des bibliothèques déclarées.
- Notebooks, Vue, Svelte, clés privées écrites dans le code, directives TLS.

### Corrigé
- Un dossier nommé `build`, `dist` ou `venv` n'était jamais lu.

## 1.2.0

### Ajouté
- JavaScript, TypeScript et Java.
- Verdict à trois niveaux et liste des zones non vues.

## 1.1.0

### Corrigé
- Plusieurs faux positifs et oublis relevés sur des dépôts réels.
- Temps d'analyse excessif sur des fichiers fabriqués.

## 1.0.0

- Première version : analyse Python, certificats, TLS, CBOM, scores, contrôle de PR.
