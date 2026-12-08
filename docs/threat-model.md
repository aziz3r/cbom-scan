# Modèle de menace

## Ce que protège l'outil

Il aide une équipe **de bonne foi** à voir sa cryptographie et à éviter
d'introduire par inadvertance un usage interdit. Ce **n'est pas** une barrière
contre un développeur malveillant : une analyse statique se contourne.

## Garanties visées (et testées)

| Garantie | Comment | Test |
|---|---|---|
| Par défaut, le code analysé ne tourne que dans un conteneur sans réseau, jamais sur la machine | Image préparée puis `--network none` ; la machine exige `--no-sandbox` | `test_by_default_tests_run_in_a_prepared_image_never_on_the_host` |
| `--static-only` n'exécute rien ; le fichier du projet ne choisit pas la commande | Options de ligne de commande seulement | `test_a_configuration_file_cannot_ask_for_execution` |
| `--sandbox` n'a ni réseau ni privilège, et ne modifie pas le projet | Conteneur Docker jetable, aucun montage | `test_sandbox_observes_without_network_nor_privileges` |
| Une observation n'efface pas une alerte bloquante | Les alertes bloquantes sont conservées | `test_an_observation_never_erases_a_blocking_finding` |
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

`cbom-trace` et `--execute … --no-sandbox` lancent la commande avec vos droits, sans
isolation. Ne les utilisez pas sur du code non fiable, et jamais dans une CI qui dispose
de secrets pour une PR de fork. L'action GitHub ne les utilise jamais.

**La préparation de l'image a accès au réseau** et lance le code d'installation des
dépendances déclarées par le projet, y compris celles d'une Pull Request. Elle se fait
dans un conteneur de construction, sans les secrets de la machine, mais ce code peut
joindre le réseau. Pour un code inconnu, utilisez `--static-only`.

Le conteneur limite les dégâts mais **n'est pas une frontière parfaite** : un conteneur
partage le noyau de son hôte, et l'image choisie doit être digne de confiance.

Pour les lignes non testées, des **fonctions du projet sont appelées avec des valeurs
inventées**, dans le même conteneur. Cela peut déclencher des actions que les tests
évitent (suppression de fichiers de la copie, boucles) : c'est la raison pour laquelle
ces appels n'ont jamais lieu avec `--no-sandbox`. `--no-explore` les désactive.

La base apprise (`cbom-learned.yml`) vient d'observations qu'un programme hostile peut
falsifier : c'est pourquoi une entrée nouvelle ne bloque pas et qu'aucune ne retire une
alerte. Sur une PR, l'action utilise celle de la branche de base.

Le journal est écrit par le programme observé : il peut le falsifier, détecter les
crochets ou les contourner. L'observation n'est pas une preuve.

## Cas des forks

Pour une PR venant d'un fork, le jeton est en lecture seule : le commentaire
échoue sans bloquer l'analyse, et le rapport reste disponible dans le résumé du
job et les artefacts. **N'utilisez pas `pull_request_target`** pour contourner
cette limite en récupérant le code de la PR.

## Périmètre non couvert

- les langages autres que Python, JavaScript, TypeScript et Java : comptés comme manque et non analysés.
  Seule une recherche textuelle de noms (`GN001`, jamais bloquante) y est faite ; elle se contourne
  en construisant le nom ou en passant par un alias ;
- pour JavaScript, TypeScript et Java : seules les API listées sont vues, avec un suivi limité des
  valeurs entre fichiers (modules relatifs en JavaScript, constantes `static final` en Java) ;
- les bibliothèques tierces appelées indirectement : seules les API reconnues
  sont vues. Python : `hashlib`, `hmac`, `cryptography`, PyCryptodome, pyOpenSSL,
  PyJWT, python-jose, `ssl`, `requests`, `httpx`, `bcrypt`, `argon2`, `random`.
  JavaScript/TypeScript : `crypto` de Node, Web Crypto, `jsonwebtoken`, CryptoJS,
  bcrypt, argon2. Java : JCA/JCE, commons-codec, Guava. La couverture de chacune
  est partielle ;
- les configurations autres que les directives TLS reconnues (Kubernetes, Terraform en détail),
  les images de conteneurs, la configuration réelle des HSM et des services cloud (seuls
  les appels Python reconnus sont lus), l'intérieur des programmes compilés (indices seulement) ;
- la qualité de l'emploi : rotation et stockage des clés, canaux auxiliaires. Le nonce répété
  n'est détecté qu'à l'exécution, en Python, au sein d'un même processus ;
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
