#!/usr/bin/env python3
"""Schémas et graphiques propres au rapport PDF (docs/rapport/figures/).

Les valeurs des graphiques de mesure viennent de benchmarks/REVIEW.md et RESULTS.md ;
le nombre de règles par gravité est lu dans la politique.

    python docs/schemas/rapport.py
"""

import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent.parent / "src")]

from generer import THEMES, Dessin  # noqa: E402

from cbomscan.policy import ruleset  # noqa: E402

OUTPUT = HERE.parent / "rapport" / "figures"


def rect(d, x, y, w, h, couleur, rayon=3):
    d.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rayon}" fill="{d.c[couleur]}"/>')


def menace(c):
    d = Dessin(940, 330, "Collecter maintenant, déchiffrer plus tard", c)
    d.boite(30, 40, 230, 78, "Aujourd'hui", "un attaquant enregistre des", "échanges chiffrés en RSA")
    d.boite(355, 40, 230, 78, "Entre-temps", "il les conserve, sans pouvoir", "les lire")
    d.boite(680, 40, 230, 78, "Plus tard", "un ordinateur quantique casse", "la clé : tout est lu", couleur="rouge")
    d.fleche((260, 79), (351, 79))
    d.fleche((585, 79), (676, 79))
    d.texte(470, 158, "L'inégalité de Mosca : si X + Y > Z, il est déjà tard", 13.5, "accent", True)
    rect(d, 100, 182, 360, 30, "accent")
    rect(d, 464, 182, 190, 30, "ambre")
    rect(d, 100, 224, 460, 30, "rouge")
    d.texte(280, 202, "X : les données restent secrètes", 11, "fond", True)
    d.texte(559, 202, "Y : migrer", 11, "fond", True)
    d.texte(330, 244, "Z : arrivée de la menace (hypothèse)", 11, "fond", True)
    d.fleche((654, 214), (654, 276), pointille=True)
    d.fleche((560, 256), (560, 276), pointille=True)
    d.texte(607, 290, "période exposée", 11, "rouge", True)
    return d


def statique(c):
    d = Dessin(940, 300, "De la ligne de code au fait", c)
    d.boite(18, 40, 200, 90, "Texte", "import hashlib as h", "ALGO = \"md5\"", "h.new(ALGO, password)")
    d.boite(262, 40, 200, 90, "Arbre syntaxique", "appel : h.new", "arguments : ALGO,", "password")
    d.boite(506, 40, 200, 90, "Résolution des noms", "h → hashlib", "ALGO → \"md5\"", "password → secret")
    d.boite(750, 40, 172, 90, "Fait (Asset)", "MD5, ligne 3", "usage : mot de", "passe", couleur="accent")
    for x in (218, 462, 706):
        d.fleche((x, 85), (x + 40, 85), accent=True)
    d.boite(506, 180, 200, 70, "Valeur indéterminable", "l'actif est « inconnu »,", "jamais conforme", couleur="ambre")
    d.boite(262, 180, 200, 70, "Fichier illisible", "zone aveugle", "dans le rapport", couleur="ambre")
    d.fleche((606, 130), (606, 176), pointille=True)
    d.fleche((362, 130), (362, 176), pointille=True)
    d.texte(470, 282, "Un nom écrit dans un commentaire ou une phrase n'est pas un appel : il n'apparaît pas dans l'arbre.",
            12, "doux")
    return d


def modele(c):
    d = Dessin(940, 340, "Le modèle de données", c)
    d.boite(30, 40, 240, 150, "Asset (un fait)", "algorithme, chemin, ligne", "taille de clé, mode, courbe",
            "usage, confiance", "source : code, fichier,", "réseau, exécution", "drapeaux (preuve)", couleur="accent")
    d.boite(350, 40, 240, 150, "Finding (un jugement)", "règle, gravité", "axe classique", "axe quantique",
            "recommandation, référence", "bloquant, priorité", "empreinte, statut")
    d.boite(670, 40, 240, 150, "ScanResult", "liste des Finding", "couverture", "scores", "verdict et motifs",
            "bilan d'exécution")
    d.fleche((270, 115), (346, 115), accent=True)
    d.texte(310, 105, "règles", 11, "doux")
    d.fleche((590, 115), (666, 115))
    d.boite(30, 232, 240, 70, "BlindSpot", "un endroit où l'outil sait", "qu'il n'a pas vu", couleur="ambre")
    d.fleche((270, 267), (790, 267), (790, 194), pointille=True)
    d.texte(530, 258, "ajouté à la couverture", 11, "doux")
    return d


def scores(c):
    d = Dessin(940, 300, "Calcul du score d'hygiène sur l'exemple vulnerable", c)
    etapes = [("Départ", "100", "texte"), ("CR010", "− 25", "rouge"), ("CR005", "− 25", "rouge"),
              ("3 alertes PQC", "− 0", "ambre"), ("Plafond critique", "≤ 49", "rouge"), ("Hygiène", "49", "accent")]
    for rang, (titre, valeur, couleur) in enumerate(etapes):
        x = 18 + rang * 155
        d.boite(x, 40, 129, 70, titre, "", couleur=couleur if couleur != "texte" else "bord")
        d.texte(x + 64.5, 96, valeur, 17, couleur, True)
        if rang < 5:
            d.fleche((x + 129, 75), (x + 153, 75))
    d.texte(470, 160, "Préparation post-quantique du même exemple", 13.5, "accent", True)
    d.boite(180, 184, 250, 66, "Usages à clé publique", "RSA-1024 (3) + ECDSA (2 + 2 + 2)")
    d.boite(510, 184, 250, 66, "Résistants ou hybrides", "aucun")
    d.fleche((430, 217), (506, 217))
    d.texte(470, 282, "Score = 100 × 0 / 9 = 0. Le hachage et le chiffrement symétrique n'entrent pas dans ce calcul.",
            12, "doux")
    return d


def exploration(c):
    d = Dessin(940, 300, "Atteindre une branche non testée", c)
    d.boite(18, 90, 190, 80, "Ligne jamais", "exécutée", "if mode == \"legacy-v1\"")
    d.boite(260, 90, 190, 80, "Lire la fonction", "constantes comparées,", "attributs, clés, variables")
    d.boite(502, 90, 190, 80, "Inventer des valeurs", "\"legacy-v1\", objets", "factices, clés jetables")
    d.boite(744, 90, 178, 80, "Appeler", "dans le conteneur,", "durée limitée", couleur="accent")
    for x in (208, 450, 692):
        d.fleche((x, 130), (x + 48, 130), accent=True)
    d.fleche((833, 170), (833, 214), (597, 214), (597, 174), pointille=True)
    d.texte(715, 232, "tant que la ligne n'est pas atteinte", 11, "doux")
    d.texte(470, 30, "Ce qui n'est découvert qu'ainsi reste « à vérifier » : la valeur peut ne jamais se produire.", 12.5,
            "ambre", True)
    d.texte(470, 276, "Les essais sont les mêmes d'un lancement à l'autre ; les clés jetables, elles, sont tirées au hasard.",
            12, "doux")
    return d


def nonce(c):
    d = Dessin(940, 290, "Détecter un nonce réutilisé", c)
    d.boite(30, 40, 240, 70, "Message 1", "clé K, nonce N", "« premier »")
    d.boite(30, 150, 240, 70, "Message 2", "clé K, nonce N", "« second »")
    d.boite(360, 95, 240, 70, "En mémoire", "empreinte salée de (K, N)", "→ empreinte du message")
    d.boite(690, 95, 220, 70, "CR018 critique", "même (K, N),", "messages différents", couleur="rouge")
    d.fleche((270, 75), (356, 115))
    d.fleche((270, 185), (356, 145))
    d.fleche((600, 130), (686, 130), accent=True)
    d.texte(470, 252, "Chiffrer deux fois le même message avec le même nonce n'est pas signalé : aucun faux positif sur les",
            12, "doux")
    d.texte(470, 270, "vecteurs de test. Ni la clé ni les messages ne sont écrits.", 12, "doux")
    return d


def cbom(c):
    d = Dessin(940, 320, "Structure du CBOM CycloneDX", c)
    d.boite(360, 24, 220, 52, "bom (CycloneDX 1.6)", "validé avant écriture", couleur="accent")
    d.boite(40, 124, 250, 62, "metadata", "outil, date, projet analysé,", "scores et verdict")
    d.boite(345, 124, 250, 62, "components", "un par algorithme, protocole,", "certificat ou clé")
    d.boite(650, 124, 250, 62, "dependencies", "bibliothèques déclarées", "et leur prise en charge")
    for x in (165, 470, 775):
        d.fleche((470, 76), (470, 98), (x, 98), (x, 120))
    d.boite(180, 232, 260, 64, "cryptoProperties", "primitive, paramètre, mode,", "niveau de sécurité NIST")
    d.boite(500, 232, 260, 64, "evidence.occurrences", "fichier, ligne, fonction,", "règle et confiance")
    d.fleche((470, 186), (470, 208), (310, 208), (310, 228))
    d.fleche((470, 186), (470, 208), (630, 208), (630, 228))
    return d


def integration(c):
    d = Dessin(940, 250, "L'intégration continue du projet", c)
    d.boite(18, 90, 160, 60, "git push", "ou Pull Request")
    d.boite(260, 20, 300, 62, "qualité", "ruff, mypy strict, couverture ≥ 90 %,", "le projet s'analyse lui-même")
    d.boite(260, 94, 300, 52, "tests", "Python 3.11, 3.12, 3.13 · Java · Node")
    d.boite(260, 158, 300, 62, "docker", "construction de l'image,", "vérification des codes de sortie")
    d.boite(700, 90, 220, 60, "Résultat", "visible sur le commit", couleur="accent")
    for y in (51, 120, 189):
        d.fleche((178, 120), (218, 120), (218, y), (256, y))
        d.fleche((560, y), (640, y), (640, 120), (696, 120))
    return d


def barres(c, titre, series, groupes, maximum, unite="", hauteur=300):
    """Barres groupées : series = [(nom, couleur)], groupes = [(étiquette, [valeurs])]."""
    d = Dessin(940, hauteur, titre, c)
    d.texte(470, 28, titre, 14, "texte", True)
    base, haut = hauteur - 52, 66
    largeur = 880 / len(groupes)
    barre = min(52, (largeur - 24) / len(series))
    for rang, (etiquette, valeurs) in enumerate(groupes):
        debut = 30 + rang * largeur + (largeur - barre * len(series)) / 2
        for position, valeur in enumerate(valeurs):
            h = (base - haut) * valeur / maximum
            x = debut + position * barre
            rect(d, x + 2, base - h, barre - 4, max(h, 1), series[position][1])
            affiche = f"{valeur:g}".replace(".", ",") + unite
            d.texte(x + barre / 2, base - h - 6, affiche, 11, "texte", True)
        d.texte(30 + rang * largeur + largeur / 2, base + 18, etiquette, 11, "doux", maximum=largeur)
    d.parts.append(f'<line x1="24" y1="{base}" x2="916" y2="{base}" stroke="{c["bord"]}" stroke-width="1.5"/>')
    if len(series) > 1:
        x = 470 - 100 * len(series) / 2
        for nom, couleur in series:
            rect(d, x, hauteur - 18, 11, 11, couleur)
            d.texte(x + 17, hauteur - 8, nom, 11, "doux", ancre="start")
            x += 110
    return d


def graphe_rappel(c):
    return barres(c, "Usages retrouvés selon la référence (%)", [("retrouvés", "accent")],
                  [("Python, motifs", [98.5]), ("JS et Java, motifs", [99.8]), ("Python, CBOMkit", [64]),
                   ("Java, CBOMkit", [84])], 100, " %")


def graphe_cbomkit(c):
    return barres(c, "Comparaison avec CBOMkit : usages retrouvés", [("CBOMkit", "bord"), ("avant", "ambre"),
                                                                     ("après", "vert")],
                  [("Python", [36, 8, 23]), ("Java", [19, 0, 16])], 40)


def graphe_durees(c):
    return barres(c, "Durée de lecture en secondes", [("secondes", "accent")],
                  [("PyJWT", [0.4]), ("Flask", [0.6]), ("Paramiko", [1.0]), ("cryptography", [4.3]),
                   ("PyCryptodome", [4.7]), ("Django (chargé)", [22.5])], 24, " s")


def graphe_regles(c):
    nombres = Counter(r["severity"] for r in ruleset()["rules"])
    ordre = [("critical", "critique"), ("high", "élevée"), ("medium", "moyenne"), ("quantum", "attention PQC"),
             ("review", "à vérifier"), ("info", "info"), ("ok", "conforme")]
    return barres(c, "Règles par gravité", [("règles", "accent")],
                  [(nom, [nombres[cle]]) for cle, nom in ordre], max(nombres.values()) + 1)


FIGURES = {"menace": menace, "analyse-statique": statique, "modele": modele, "scores": scores,
           "exploration": exploration, "nonce": nonce, "cbom": cbom, "integration": integration,
           "graphe-rappel": graphe_rappel, "graphe-cbomkit": graphe_cbomkit, "graphe-durees": graphe_durees,
           "graphe-regles": graphe_regles}

if __name__ == "__main__":
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for nom, fabrique in FIGURES.items():
        (OUTPUT / f"{nom}.svg").write_text(fabrique(THEMES[""]).svg(), encoding="utf-8")
    print(f"{len(FIGURES)} figures écrites dans docs/rapport/figures/")
