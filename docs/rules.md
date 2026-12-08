# Règles

Version de la politique : 1.2. Fichier généré par `scripts/build_rules_doc.py` : ne pas le modifier à la main.

La première règle qui correspond l'emporte. Avec `--strict-pqc`, tout usage vulnérable au quantique bloque également.

Les références indiquent l'origine d'une règle. Les gravités et les seuils sont des choix de ce projet, **pas** une certification de conformité.

| Ordre | Règle | Gravité | Bloque | Intitulé | Référence |
|--:|---|---|---|---|---|
| 1 | GN001 | À VÉRIFIER | non | Nom d'algorithme risqué repéré par recherche textuelle | Limite de l'outil |
| 2 | GN002 | À VÉRIFIER | non | Usage obtenu en appelant le code avec des valeurs inventées | Limite de l'outil |
| 3 | IN001 | INFO | non | Hachage déclaré hors usage de sécurité | Documentation Python, module hashlib |
| 4 | CR008 | CRITIQUE | oui | Vérification du certificat TLS désactivée | CWE-295 |
| 5 | CR009 | CRITIQUE | oui | Jeton JWT accepté ou émis sans signature vérifiée | RFC 8725 ; CWE-347 |
| 6 | CR012 | ÉLEVÉE | oui | Générateur pseudo-aléatoire non cryptographique pour un secret | CWE-338 |
| 7 | CR007 | CRITIQUE | oui | Version de protocole obsolète | RFC 8996 ; RFC 7568 ; RFC 6176 |
| 8 | CR010 | CRITIQUE | oui | Mot de passe haché avec une fonction rapide | OWASP Password Storage Cheat Sheet |
| 9 | CR010 | ÉLEVÉE | oui | Mot de passe haché avec une fonction rapide | OWASP Password Storage Cheat Sheet |
| 10 | CR011 | ÉLEVÉE | oui | Nombre d'itérations PBKDF2 insuffisant | OWASP Password Storage Cheat Sheet |
| 11 | RV004 | À VÉRIFIER | non | Nombre d'itérations PBKDF2 non résolu | Limite de l'analyse statique |
| 12 | RV006 | À VÉRIFIER | non | SHA-1 utilisé dans un remplissage OAEP/MGF1 | RFC 8017 |
| 13 | RV008 | MOYENNE | non | MD5 ou SHA-1 transmis comme paramètre | RFC 6151 |
| 14 | RV007 | MOYENNE | non | MD5 ou SHA-1 utilisé comme empreinte d'identification | RFC 6151 ; RFC 4716 |
| 15 | CR001 | CRITIQUE | oui | MD2/MD4/MD5, résistance aux collisions cassée | RFC 6151 |
| 16 | CR002 | CRITIQUE | oui | SHA-1, résistance aux collisions cassée | NIST SP 800-131A |
| 17 | RV001 | MOYENNE | non | HMAC reposant sur MD5 ou SHA-1 | RFC 6151 ; NIST SP 800-131A |
| 18 | CR003 | CRITIQUE | oui | Chiffrement obsolète | NIST SP 800-131A ; RFC 7465 |
| 19 | CR004 | CRITIQUE | oui | Mode ECB, la structure des données reste visible | NIST SP 800-38A |
| 20 | CR013 | ÉLEVÉE | oui | Chiffrement déprécié (bloc de 64 bits) | NIST SP 800-131A ; attaque Sweet32 |
| 21 | RV002 | À VÉRIFIER | non | Mode de chiffrement sans authentification intégrée | NIST SP 800-38A ; CWE-353 |
| 22 | CR005 | CRITIQUE | oui | Taille de clé insuffisante | NIST SP 800-131A ; ANSSI, guide des mécanismes cryptographiques |
| 23 | CR006 | CRITIQUE | oui | Courbe elliptique trop petite | NIST SP 800-131A |
| 24 | CR016 | ÉLEVÉE | oui | Clé privée présente dans le dépôt | CWE-321 |
| 25 | CR014 | ÉLEVÉE | oui | Certificat expiré | RFC 5280 |
| 26 | CR015 | MOYENNE | non | Certificat proche de l'expiration | Politique cbom-scan (moins de 30 jours) |
| 27 | CR017 | MOYENNE | non | DSA est déprécié pour la signature | NIST FIPS 186-5 |
| 28 | RV003 | MOYENNE | non | Remplissage RSA PKCS#1 v1.5 pour le chiffrement | RFC 8017 ; attaque de Bleichenbacher |
| 29 | RV004 | À VÉRIFIER | non | Paramètre non résolu | Limite de l'analyse statique |
| 30 | PQ004 | CONFORME | non | Composant classique d'un schéma hybride | ANSSI, avis sur la migration post-quantique |
| 31 | PQ001 | ATTENTION PQC | non | Établissement de clé vulnérable au quantique | NIST FIPS 203 ; ANSSI, avis sur la migration post-quantique |
| 32 | PQ002 | ATTENTION PQC | non | Signature vulnérable au quantique | NIST FIPS 204 et 205 |
| 33 | PQ003 | ATTENTION PQC | non | Clé publique vulnérable au quantique | NIST FIPS 203, 204 et 205 |
| 34 | RV005 | À VÉRIFIER | non | Taille de clé AES non déterminée | Limite de l'analyse statique |
| 35 | IN002 | INFO | non | AES-128 ou AES-192 | ANSSI, avis sur la migration post-quantique |
| 36 | IN003 | INFO | non | Protocole TLS actuel | RFC 9325 |
| 37 | OK001 | CONFORME | non | Aucune règle enfreinte | Politique cbom-scan |
