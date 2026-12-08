# Règles

Version de la politique : 1.0. Fichier généré par `scripts/build_rules_doc.py` : ne pas le modifier à la main.

La première règle qui correspond l'emporte. Avec `--strict-pqc`, tout usage vulnérable au quantique bloque également.

Les références indiquent l'origine d'une règle. Les gravités et les seuils sont des choix de ce projet, **pas** une certification de conformité.

| Ordre | Règle | Gravité | Bloque | Intitulé | Référence |
|--:|---|---|---|---|---|
| 1 | IN001 | INFO | non | Hachage déclaré hors usage de sécurité | Documentation Python, module hashlib |
| 2 | CR008 | CRITIQUE | oui | Vérification du certificat TLS désactivée | CWE-295 |
| 3 | CR009 | CRITIQUE | oui | Jeton JWT accepté ou émis sans signature vérifiée | RFC 8725 ; CWE-347 |
| 4 | CR012 | ÉLEVÉE | oui | Générateur pseudo-aléatoire non cryptographique pour un secret | CWE-338 |
| 5 | CR007 | CRITIQUE | oui | Version de protocole obsolète | RFC 8996 ; RFC 7568 ; RFC 6176 |
| 6 | CR010 | CRITIQUE | oui | Mot de passe haché avec une fonction rapide | OWASP Password Storage Cheat Sheet |
| 7 | CR010 | ÉLEVÉE | oui | Mot de passe haché avec une fonction rapide | OWASP Password Storage Cheat Sheet |
| 8 | CR011 | ÉLEVÉE | oui | Nombre d'itérations PBKDF2 insuffisant | OWASP Password Storage Cheat Sheet |
| 9 | RV004 | À VÉRIFIER | non | Nombre d'itérations PBKDF2 non résolu | Limite de l'analyse statique |
| 10 | RV006 | À VÉRIFIER | non | SHA-1 utilisé dans un remplissage OAEP/MGF1 | RFC 8017 |
| 11 | RV008 | MOYENNE | non | MD5 ou SHA-1 transmis comme paramètre | RFC 6151 |
| 12 | RV007 | MOYENNE | non | MD5 ou SHA-1 utilisé comme empreinte d'identification | RFC 6151 ; RFC 4716 |
| 13 | CR001 | CRITIQUE | oui | MD2/MD4/MD5, résistance aux collisions cassée | RFC 6151 |
| 14 | CR002 | CRITIQUE | oui | SHA-1, résistance aux collisions cassée | NIST SP 800-131A |
| 15 | RV001 | MOYENNE | non | HMAC reposant sur MD5 ou SHA-1 | RFC 6151 ; NIST SP 800-131A |
| 16 | CR003 | CRITIQUE | oui | Chiffrement obsolète | NIST SP 800-131A ; RFC 7465 |
| 17 | CR004 | CRITIQUE | oui | Mode ECB, la structure des données reste visible | NIST SP 800-38A |
| 18 | CR013 | ÉLEVÉE | oui | Chiffrement déprécié (bloc de 64 bits) | NIST SP 800-131A ; attaque Sweet32 |
| 19 | RV002 | À VÉRIFIER | non | Mode de chiffrement sans authentification intégrée | NIST SP 800-38A ; CWE-353 |
| 20 | CR005 | CRITIQUE | oui | Taille de clé insuffisante | NIST SP 800-131A ; ANSSI, guide des mécanismes cryptographiques |
| 21 | CR006 | CRITIQUE | oui | Courbe elliptique trop petite | NIST SP 800-131A |
| 22 | CR016 | ÉLEVÉE | oui | Clé privée présente dans le dépôt | CWE-321 |
| 23 | CR014 | ÉLEVÉE | oui | Certificat expiré | RFC 5280 |
| 24 | CR015 | MOYENNE | non | Certificat proche de l'expiration | Politique cbom-scan (moins de 30 jours) |
| 25 | CR017 | MOYENNE | non | DSA est déprécié pour la signature | NIST FIPS 186-5 |
| 26 | RV003 | MOYENNE | non | Remplissage RSA PKCS#1 v1.5 pour le chiffrement | RFC 8017 ; attaque de Bleichenbacher |
| 27 | RV004 | À VÉRIFIER | non | Paramètre non résolu | Limite de l'analyse statique |
| 28 | PQ004 | CONFORME | non | Composant classique d'un schéma hybride | ANSSI, avis sur la migration post-quantique |
| 29 | PQ001 | ATTENTION PQC | non | Établissement de clé vulnérable au quantique | NIST FIPS 203 ; ANSSI, avis sur la migration post-quantique |
| 30 | PQ002 | ATTENTION PQC | non | Signature vulnérable au quantique | NIST FIPS 204 et 205 |
| 31 | PQ003 | ATTENTION PQC | non | Clé publique vulnérable au quantique | NIST FIPS 203, 204 et 205 |
| 32 | RV005 | À VÉRIFIER | non | Taille de clé AES non déterminée | Limite de l'analyse statique |
| 33 | IN002 | INFO | non | AES-128 ou AES-192 | ANSSI, avis sur la migration post-quantique |
| 34 | IN003 | INFO | non | Protocole TLS actuel | RFC 9325 |
| 35 | OK001 | CONFORME | non | Aucune règle enfreinte | Politique cbom-scan |
