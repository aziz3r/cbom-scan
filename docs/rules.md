# Règles

Version de la politique : 1.4. Fichier généré par `scripts/build_rules_doc.py` : ne pas le modifier à la main.

La première règle qui correspond l'emporte. Avec `--strict-pqc`, tout usage vulnérable au quantique bloque également.

Les références indiquent l'origine d'une règle. Les gravités et les seuils sont des choix de ce projet, **pas** une certification de conformité.

| Ordre | Règle | Gravité | Bloque | Intitulé | Référence |
|--:|---|---|---|---|---|
| 1 | GN001 | À VÉRIFIER | non | Nom d'algorithme risqué repéré par recherche textuelle | Limite de l'outil |
| 2 | GN002 | À VÉRIFIER | non | Usage obtenu en appelant le code avec des valeurs inventées | Limite de l'outil |
| 3 | GN003 | À VÉRIFIER | non | Usage connu de la base apprise, non confirmé | Exécution antérieure |
| 4 | GN004 | À VÉRIFIER | non | Signature cryptographique repérée dans un programme compilé | Limite de l'outil |
| 5 | IN001 | INFO | non | Hachage déclaré hors usage de sécurité | Documentation Python, module hashlib |
| 6 | CR008 | CRITIQUE | oui | Vérification du certificat TLS désactivée | CWE-295 |
| 7 | CR009 | CRITIQUE | oui | Jeton JWT accepté ou émis sans signature vérifiée | RFC 8725 ; CWE-347 |
| 8 | CR012 | ÉLEVÉE | oui | Générateur pseudo-aléatoire non cryptographique pour un secret | CWE-338 |
| 9 | CR018 | CRITIQUE | oui | Même clé et même nonce pour deux messages différents | NIST SP 800-38D ; CWE-323 |
| 10 | RV009 | MOYENNE | non | Clé écrite dans un fichier de test | CWE-321 |
| 11 | CR019 | ÉLEVÉE | oui | Clé écrite en dur dans le code | CWE-321 ; CWE-798 |
| 12 | CR007 | CRITIQUE | oui | Version de protocole obsolète | RFC 8996 ; RFC 7568 ; RFC 6176 |
| 13 | CR010 | CRITIQUE | oui | Mot de passe haché avec une fonction rapide | OWASP Password Storage Cheat Sheet |
| 14 | CR010 | ÉLEVÉE | oui | Mot de passe haché avec une fonction rapide | OWASP Password Storage Cheat Sheet |
| 15 | CR011 | ÉLEVÉE | oui | Nombre d'itérations PBKDF2 insuffisant | OWASP Password Storage Cheat Sheet |
| 16 | RV004 | À VÉRIFIER | non | Nombre d'itérations PBKDF2 non résolu | Limite de l'analyse statique |
| 17 | RV006 | À VÉRIFIER | non | SHA-1 utilisé dans un remplissage OAEP/MGF1 | RFC 8017 |
| 18 | RV008 | MOYENNE | non | MD5 ou SHA-1 transmis comme paramètre | RFC 6151 |
| 19 | RV007 | MOYENNE | non | MD5 ou SHA-1 utilisé comme empreinte d'identification | RFC 6151 ; RFC 4716 |
| 20 | CR001 | CRITIQUE | oui | MD2/MD4/MD5, résistance aux collisions cassée | RFC 6151 |
| 21 | CR002 | CRITIQUE | oui | SHA-1, résistance aux collisions cassée | NIST SP 800-131A |
| 22 | RV001 | MOYENNE | non | HMAC reposant sur MD5 ou SHA-1 | RFC 6151 ; NIST SP 800-131A |
| 23 | CR003 | CRITIQUE | oui | Chiffrement obsolète | NIST SP 800-131A ; RFC 7465 |
| 24 | CR004 | CRITIQUE | oui | Mode ECB, la structure des données reste visible | NIST SP 800-38A |
| 25 | CR013 | ÉLEVÉE | oui | Chiffrement déprécié (bloc de 64 bits) | NIST SP 800-131A ; attaque Sweet32 |
| 26 | RV002 | À VÉRIFIER | non | Mode de chiffrement sans authentification intégrée | NIST SP 800-38A ; CWE-353 |
| 27 | CR005 | CRITIQUE | oui | Taille de clé insuffisante | NIST SP 800-131A ; ANSSI, guide des mécanismes cryptographiques |
| 28 | CR006 | CRITIQUE | oui | Courbe elliptique trop petite | NIST SP 800-131A |
| 29 | CR016 | ÉLEVÉE | oui | Clé privée présente dans le dépôt | CWE-321 |
| 30 | CR014 | ÉLEVÉE | oui | Certificat expiré | RFC 5280 |
| 31 | CR015 | MOYENNE | non | Certificat proche de l'expiration | Politique cbom-scan (moins de 30 jours) |
| 32 | CR017 | MOYENNE | non | DSA est déprécié pour la signature | NIST FIPS 186-5 |
| 33 | RV003 | MOYENNE | non | Remplissage RSA PKCS#1 v1.5 pour le chiffrement | RFC 8017 ; attaque de Bleichenbacher |
| 34 | RV004 | À VÉRIFIER | non | Paramètre non résolu | Limite de l'analyse statique |
| 35 | PQ004 | CONFORME | non | Composant classique d'un schéma hybride | ANSSI, avis sur la migration post-quantique |
| 36 | PQ001 | ATTENTION PQC | non | Établissement de clé vulnérable au quantique | NIST FIPS 203 ; ANSSI, avis sur la migration post-quantique |
| 37 | PQ002 | ATTENTION PQC | non | Signature vulnérable au quantique | NIST FIPS 204 et 205 |
| 38 | PQ003 | ATTENTION PQC | non | Clé publique vulnérable au quantique | NIST FIPS 203, 204 et 205 |
| 39 | RV005 | À VÉRIFIER | non | Taille de clé AES non déterminée | Limite de l'analyse statique |
| 40 | IN002 | INFO | non | AES-128 ou AES-192 | ANSSI, avis sur la migration post-quantique |
| 41 | IN003 | INFO | non | Protocole TLS actuel | RFC 9325 |
| 42 | OK001 | CONFORME | non | Aucune règle enfreinte | Politique cbom-scan |
