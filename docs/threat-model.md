# Modèle de menace

## Ce que protège l'outil

Il aide une équipe **de bonne foi** à voir sa cryptographie et à éviter
d'introduire par inadvertance un usage interdit. Ce **n'est pas** une barrière
contre un développeur malveillant : une analyse statique se contourne.

## Garanties visées (et testées)

| Garantie | Comment | Test |
|---|---|---|
| `cbom-scan` n'exécute pas le code analysé | Analyse syntaxique Tree-sitter, aucun import du projet | conception |
| Un dépôt hostile ne fait pas exécuter de commande par Git | `core.fsmonitor` et hooks neutralisés | `test_hostile_git_configuration_is_not_executed` |
| Aucun code n'est sauté sur son seul nom de dossier | Décision fondée sur ce que Git suit | `test_source_in_a_folder_named_like_output_is_read` |
| `cbom-trace` n'enregistre ni donnée, ni mot de passe, ni clé | Seuls algorithme, paramètres et ligne | `test_python_program_is_observed_without_recording_any_data` |
| Le contenu des clés privées ne sort pas | Seuls le type, la taille et l'état sont conservés ; empreinte indépendante de la clé | `test_private_key_content_never_leaves_the_scanner` |
| Les liens symboliques ne font pas sortir du dossier | Non suivis, et signalés | `test_symlinks_are_not_followed` |
| Les noms de fichiers hostiles n'injectent rien | Échappement Markdown et HTML, `textContent`, CSP, caractères de contrôle retirés | `test_hostile_file_names_are_neutralized` |
| Un paramètre non résolu n'est pas déclaré conforme | Classement « à vérifier » ou état « inconnu » | `test_unresolved_is_never_declared_safe` |
| Une analyse impossible ne vaut pas une réussite | Code de sortie 2 | `test_errors_exit_with_code_2`, `test_invalid_input_fails_closed` |
| Une faute de frappe dans la configuration ne désactive rien | Clés inconnues refusées | `test_invalid_config_is_rejected` |
| Une PR ne choisit ni sa baseline ni sa configuration | Les deux viennent de la branche de base | `test_pull_request_cannot_exclude_its_own_files` |

Les cas « non résolu » couverts par le test sont ceux qu'il énumère. La relecture
sur des dépôts réels a déjà révélé un cas oublié (HMAC de PyCryptodome) :
d'autres peuvent exister.

## Menaces restantes

| Menace | Conséquence | Mesure à prendre |
|---|---|---|
| Cryptographie construite à l'exécution | Résolue quand les noms sont constants (`getattr`, `importlib`, `exec`, dictionnaire, `self.x`) ; sinon déclarée en **zone aveugle** pour les cas reconnus, ou non détectée (fonction renvoyée par une fonction, élément de liste, boucle, injection de dépendances) | Relire les zones aveugles ; analyse dynamique |
| Bibliothèque cryptographique non prise en charge | Ses appels ne sont pas vus ; l'import est signalé en zone aveugle pour les bibliothèques de la liste | Relecture ; ajouter un gestionnaire |
| La PR modifie le workflow lui-même | Contrôle supprimé ou neutralisé | Protection de branche, `CODEOWNERS` sur `.github/`, workflow imposé par l'organisation |
| Exception en ligne abusive | Alerte masquée | Les exceptions actives sont listées dans le commentaire de PR ; les relire |
| Fichier de plus de 5 Mo, dépendances non suivies par Git | Non analysé | Tout est listé ; limite réglable |
| Fichier avec erreur de syntaxe | Analyse partielle | Signalé dans la couverture ; **ne bloque pas** |
| Fichier renommé ou ligne signalée modifiée | La dette existante réapparaît comme nouvelle | Choix prudent assumé |
| Fichier conçu pour épuiser les ressources | CI lente ou en échec (jamais validée) | `timeout-minutes` sur le job |
| Dépendances de l'action compromises | Exécution de code dans la CI | Épingler les actions par SHA, verrouiller les dépendances Python (non fait ici) |
| `--tls` pointé vers un service interne par un tiers | Sondage du réseau (SSRF) | L'action n'expose pas `--tls` ; ne jamais construire la cible depuis une entrée non fiable |

## L'analyse dynamique exécute du code

`cbom-trace` lance la commande que vous lui donnez, avec vos droits. Il n'isole rien.
Ne l'utilisez pas sur du code non fiable, et jamais dans une CI qui dispose de secrets
pour une PR de fork. L'action GitHub ne le lance pas. Un programme peut aussi détecter
les crochets et les contourner : l'observation n'est pas une preuve.

## Cas des forks

Pour une PR venant d'un fork, le jeton est en lecture seule : le commentaire
échoue sans bloquer l'analyse, et le rapport reste disponible dans le résumé du
job et les artefacts. **N'utilisez pas `pull_request_target`** pour contourner
cette limite en récupérant le code de la PR.

## Périmètre non couvert

- les langages autres que Python, JavaScript, TypeScript et Java (comptés comme manque, non analysés) ;
- pour JavaScript, TypeScript et Java : seules les API listées sont vues, sans suivi des valeurs entre fichiers ni entre fonctions ;
- une bibliothèque importée par un chemin relatif (`require("../")`) n'est pas reconnue, et rien ne le signale ;
- les bibliothèques tierces appelées indirectement : seules les API reconnues
  sont vues. Python : `hashlib`, `hmac`, `cryptography`, PyCryptodome, pyOpenSSL,
  PyJWT, python-jose, `ssl`, `requests`, `httpx`, `bcrypt`, `argon2`, `random`.
  JavaScript/TypeScript : `crypto` de Node, Web Crypto, `jsonwebtoken`, CryptoJS,
  bcrypt, argon2. Java : JCA/JCE, commons-codec, Guava. La couverture de chacune
  est partielle ;
- les configurations autres que les directives TLS reconnues (Kubernetes, Terraform en détail),
  les images de conteneurs, les HSM et les services cloud ;
- la qualité de l'emploi : réutilisation de nonce, gestion et rotation des clés,
  canaux auxiliaires ;
- les suites TLS 1.3 (seule la suite négociée est relevée) et les suites
  absentes de la liste testée ;
- le groupe d'échange TLS : seul le groupe négocié avec l'OpenSSL local est lu,
  pas la liste de ceux que le serveur accepte.

## Le verdict « validé »

**Aucun analyseur ne peut prouver qu'un projet est sûr.** L'outil distingue donc :

| Verdict | Sens |
|---|---|
| Bloqué | une règle est enfreinte |
| Validé avec réserves | aucune violation dans ce qui a été lu, mais des zones n'ont pas été vues (listées) |
| Validé | aucune violation dans ce qui a été analysé, et aucun manque **connu** |

« Validé » ne couvre que les API reconnues : un manque que l'outil ignore ne peut
pas apparaître. `--fail-on-incomplete` bloque aussi sur les réserves.

Un CBOM propre **ne prouve aucune conformité** (ANSSI, NIST ou autre).
