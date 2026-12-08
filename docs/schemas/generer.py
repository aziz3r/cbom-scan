#!/usr/bin/env python3
"""Engendre les schémas SVG (clairs et sombres) et refuse un texte qui déborde.

    python docs/schemas/generer.py
"""

from pathlib import Path
from xml.sax.saxutils import escape

OUTPUT = Path(__file__).resolve().parent.parent
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, Roboto, sans-serif"
THEMES = {
    "": {"fond": "#ffffff", "zone": "#f7f8fa", "bord": "#d8dce2", "boite": "#ffffff", "texte": "#15171c",
         "doux": "#6b7280", "accent": "#0e7490", "rouge": "#b91c1c", "vert": "#15803d", "ambre": "#a16207"},
    "-dark": {"fond": "#0d1117", "zone": "#161b22", "bord": "#30363d", "boite": "#0d1117", "texte": "#e6edf3",
              "doux": "#8b949e", "accent": "#39c5cf", "rouge": "#ff7b72", "vert": "#3fb950", "ambre": "#d29922"},
}
WIDTHS = {True: 0.60, False: 0.53}  # largeur moyenne d'un caractère, gras ou non


class Dessin:
    def __init__(self, largeur: int, hauteur: int, titre: str, couleurs: dict[str, str]):
        self.largeur, self.hauteur, self.c = largeur, hauteur, couleurs
        self.titre = titre
        self.parts: list[str] = []

    def texte(self, x: float, y: float, contenu: str, taille: float = 12, couleur: str = "texte",
              gras: bool = False, ancre: str = "middle", maximum: float | None = None) -> None:
        etendue = len(contenu) * taille * WIDTHS[gras]
        gauche = x - etendue / 2 if ancre == "middle" else x
        limite = maximum if maximum is not None else self.largeur
        if etendue > limite or gauche < 0 or gauche + etendue > self.largeur:
            raise SystemExit(f"{self.titre} : « {contenu} » déborde ({etendue:.0f} px)")
        poids = ' font-weight="600"' if gras else ""
        self.parts.append(f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{taille}"{poids} '
                          f'fill="{self.c[couleur]}" text-anchor="{ancre}">{escape(contenu)}</text>')

    def zone(self, x: float, y: float, w: float, h: float, titre: str = "") -> None:
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{self.c["zone"]}" '
                          f'stroke="{self.c["bord"]}" stroke-width="1.5"/>')
        if titre:
            self.texte(x + w / 2, y + 24, titre, 13.5, "accent", True, maximum=w - 12)

    def boite(self, x: float, y: float, w: float, h: float, titre: str, *lignes: str, couleur: str = "bord") -> None:
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{self.c["boite"]}" '
                          f'stroke="{self.c[couleur]}" stroke-width="1.5"/>')
        bloc = 15 + 14 * len(lignes)
        haut = y + (h - bloc) / 2 + 12
        self.texte(x + w / 2, haut, titre, 12, "texte" if couleur == "bord" else couleur, True, maximum=w - 10)
        for rang, ligne in enumerate(lignes, 1):
            self.texte(x + w / 2, haut + 15 * rang, ligne, 10.5, "doux", maximum=w - 10)

    def fleche(self, *points: tuple[float, float], accent: bool = False, pointille: bool = False) -> None:
        chemin = "M " + " L ".join(f"{x} {y}" for x, y in points)
        nom = "accent" if accent else "doux"
        tirets = ' stroke-dasharray="5 4"' if pointille else ""
        self.parts.append(f'<path d="{chemin}" fill="none" stroke="{self.c[nom]}" stroke-width="1.6"{tirets} '
                          f'marker-end="url(#{nom})"/>')

    def svg(self) -> str:
        marques = "".join(
            f'<marker id="{n}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" '
            f'orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="{self.c[n]}"/></marker>'
            for n in ("doux", "accent"))
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.largeur} {self.hauteur}" '
                f'width="{self.largeur}" height="{self.hauteur}" text-rendering="geometricPrecision" role="img" aria-label="{escape(self.titre)}">'
                f'<defs>{marques}</defs><rect width="{self.largeur}" height="{self.hauteur}" rx="12" '
                f'fill="{self.c["fond"]}"/>{"".join(self.parts)}</svg>\n')


def architecture(c):
    d = Dessin(940, 560, "Architecture de cbom-scan", c)
    d.zone(18, 30, 196, 420, "Ce qui est lu")
    entrees = [("Code source", "Python, JS, TS, Java"), ("Scripts et requêtes", "shell, Dockerfile, SQL"),
               ("Certificats et clés", "PEM, DER, PKCS#12"), ("Configurations", "TLS, dépendances"),
               ("Autres langages", "recherche de noms"), ("Serveur TLS", "option --tls")]
    for rang, (titre, detail) in enumerate(entrees):
        d.boite(32, 70 + rang * 61, 168, 50, titre, detail)
    d.zone(250, 30, 300, 420, "Faits")
    d.boite(266, 70, 268, 62, "Analyseurs statiques", "arbre syntaxique Tree-sitter", "imports et constantes suivis")
    d.boite(266, 150, 268, 62, "Observation à l'exécution", "tests dans un conteneur", "sans réseau", couleur="accent")
    d.boite(266, 230, 268, 62, "Fonctions non testées", "appelées avec des valeurs", "inventées")
    d.boite(266, 310, 268, 50, "Base apprise", "cbom-learned.yml")
    d.boite(266, 380, 268, 54, "Asset", "algorithme, paramètres, ligne, preuve", couleur="accent")
    for y in (132, 212, 292, 360):
        d.fleche((400, y), (400, y + 16))
    d.zone(586, 30, 336, 420, "Jugement et sorties")
    d.boite(602, 70, 304, 58, "Politique", "rules.yaml + algorithms.yaml", "la première règle l'emporte")
    d.boite(602, 146, 304, 50, "Exceptions et baseline", "seul le nouveau bloque")
    d.boite(602, 214, 304, 50, "Deux scores et un verdict", "hygiène · préparation post-quantique")
    for y in (128, 196):
        d.fleche((754, y), (754, y + 16))
    sorties = [("CBOM CycloneDX 1.6", "validé contre le schéma"), ("SARIF", "GitHub Code Scanning"),
               ("Commentaire de PR", "Markdown"), ("Terminal, HTML", "JSON, interface")]
    for rang, (titre, detail) in enumerate(sorties):
        x, y = 602 + (rang % 2) * 156, 292 + (rang // 2) * 70
        d.boite(x, y, 148, 56, titre, detail)
    d.fleche((754, 264), (754, 288), accent=True)
    d.fleche((216, 240), (246, 240), accent=True)
    d.fleche((550, 407), (570, 407), (570, 99), (598, 99), accent=True)
    d.texte(18, 490, "Les analyseurs rapportent des faits et ne jugent jamais : toutes les gravités sont dans rules.yaml,",
            12, "doux", ancre="start")
    d.texte(18, 510, "qu'on peut lire, discuter et modifier sans toucher au code. Un paramètre inconnu n'est jamais déclaré",
            12, "doux", ancre="start")
    d.texte(18, 530, "conforme, et ce qui n'a pas pu être vu est listé dans le rapport.", 12, "doux", ancre="start")
    return d


def parcours(c):
    d = Dessin(940, 340, "Parcours d'une commande cbom-scan", c)
    etapes = [("1. Préparer", "image Docker", "des dépendances"), ("2. Exécuter", "les tests,", "sans réseau"),
              ("3. Lire", "tout le projet,", "base apprise"), ("4. Compléter", "lignes jamais", "exécutées"),
              ("5. Juger", "règles, baseline,", "exceptions"), ("6. Rendre", "verdict, CBOM,", "rapports")]
    for rang, (titre, *lignes) in enumerate(etapes):
        x = 18 + rang * 155
        d.boite(x, 50, 129, 84, titre, *lignes, couleur="accent" if rang in (1, 3) else "bord")
        if rang < 5:
            d.fleche((x + 129, 92), (x + 153, 92))
    d.boite(18, 200, 284, 66, "observé à l'exécution", "l'appel a eu lieu avec cet algorithme", couleur="vert")
    d.boite(328, 200, 284, 66, "lu, ligne exécutée / atteinte", "la ligne a tourné, avec les tests ou des", "valeurs inventées",
            couleur="ambre")
    d.boite(638, 200, 284, 66, "lu, jamais exécuté / lu seulement", "écrit dans le code, rien ne prouve", "qu'il tourne",
            couleur="rouge")
    d.texte(470, 178, "Chaque résultat garde la trace de sa preuve", 13.5, "accent", True)
    d.texte(470, 302, "Une observation peut préciser ou ajouter ; elle n'efface jamais une alerte bloquante issue du code,",
            12, "doux")
    d.texte(470, 320, "car le journal est écrit par le programme observé, qui peut mentir.", 12, "doux")
    return d


def execution(c):
    d = Dessin(940, 400, "Exécution isolée des tests", c)
    d.zone(18, 30, 250, 250, "Votre machine")
    d.boite(34, 72, 218, 50, "Projet", "jamais monté dans le conteneur")
    d.boite(34, 140, 218, 62, "Copie filtrée", "sans .git, sans .env,", "sans environnement virtuel")
    d.boite(34, 220, 218, 44, "Rapport", "chemins vérifiés")
    d.zone(330, 30, 260, 250, "Préparation (avec réseau)")
    d.boite(346, 72, 228, 62, "Image cbom-run:<empreinte>", "pip install des dépendances", "reconstruite si elles changent",
            couleur="ambre")
    d.boite(346, 160, 228, 62, "Attention", "le code d'installation des", "dépendances s'exécute ici", couleur="ambre")
    d.zone(652, 30, 270, 250, "Conteneur (sans réseau)")
    d.boite(668, 68, 238, 50, "Tests du projet", "utilisateur sans privilège", couleur="accent")
    d.boite(668, 134, 238, 62, "Mouchards", "hashlib, cryptography, ssl, jwt,", "lignes exécutées (3.12+)")
    d.boite(668, 212, 238, 52, "Journal", "algorithme et ligne, aucune donnée")
    d.fleche((143, 122), (143, 140))
    d.fleche((252, 160), (342, 110), accent=True)
    d.fleche((574, 103), (664, 93), accent=True)
    d.fleche((787, 118), (787, 134))
    d.fleche((787, 196), (787, 212))
    d.fleche((668, 240), (256, 244), accent=True)
    d.texte(18, 322, "Limites du conteneur : aucune capacité Linux, 2 Go de mémoire, 512 processus, durée bornée, supprimé après usage.",
            12, "doux", ancre="start")
    d.texte(18, 344, "Un conteneur partage le noyau de son hôte : ce n'est pas une frontière parfaite. Pour un code inconnu,",
            12, "doux", ancre="start")
    d.texte(18, 364, "utilisez --static-only, qui lit sans rien exécuter.", 12, "doux", ancre="start")
    return d


def verdict(c):
    d = Dessin(940, 330, "Comment le verdict est décidé", c)
    d.boite(30, 40, 250, 70, "Une violation bloquante ?", "critique ou élevée, nouvelle,", "ou seuil demandé non atteint")
    d.boite(345, 40, 250, 70, "Quelque chose n'a pas été vu ?", "zone aveugle, échec d'exécution,", "ligne jamais lancée")
    d.boite(660, 40, 250, 70, "Tout a été vu et exécuté", "dans le périmètre analysé")
    d.fleche((280, 75), (341, 75))
    d.fleche((595, 75), (656, 75))
    d.texte(311, 66, "non", 11, "doux")
    d.texte(626, 66, "non", 11, "doux")
    d.fleche((155, 110), (155, 158))
    d.fleche((470, 110), (470, 158))
    d.fleche((785, 110), (785, 158))
    d.texte(170, 138, "oui", 11, "doux", ancre="start")
    d.texte(485, 138, "oui", 11, "doux", ancre="start")
    d.boite(55, 162, 200, 70, "BLOQUÉ", "code de sortie 1", couleur="rouge")
    d.boite(370, 162, 200, 70, "VALIDÉ AVEC RÉSERVES", "code 0 (1 avec", "--fail-on-incomplete)", couleur="ambre")
    d.boite(685, 162, 200, 70, "VALIDÉ", "code de sortie 0", couleur="vert")
    d.texte(470, 268, "Code 2 : l'analyse n'a pas pu être faite. Une analyse impossible n'est jamais une réussite.", 12, "doux")
    d.texte(470, 292, "« Validé » signifie « aucune violation dans ce qui a été analysé », jamais « projet sûr ».", 12, "doux")
    return d


def pull_request(c):
    d = Dessin(940, 340, "Contrôle d'une Pull Request", c)
    d.boite(18, 52, 210, 70, "Branche de base", "configuration, base apprise", "et référence", couleur="accent")
    d.boite(18, 196, 210, 70, "Tête de la PR", "le code proposé")
    d.boite(290, 52, 220, 70, "Analyse de référence", "écrit la baseline : les", "problèmes déjà présents")
    d.boite(290, 196, 220, 70, "Analyse de la PR", "comparée à la baseline")
    d.boite(574, 124, 180, 70, "Nouveau ?", "empreinte sans numéro", "de ligne")
    d.boite(800, 52, 122, 70, "Ancien", "signalé,", "ne bloque pas", couleur="ambre")
    d.boite(800, 196, 122, 70, "Nouveau", "bloque si", "grave", couleur="rouge")
    d.fleche((228, 87), (286, 87), accent=True)
    d.fleche((228, 231), (286, 231))
    d.fleche((510, 87), (664, 87), (664, 120), accent=True)
    d.fleche((510, 231), (664, 231), (664, 198))
    d.fleche((754, 140), (796, 100))
    d.fleche((754, 178), (796, 218))
    d.texte(470, 304, "Une PR ne peut ni se fabriquer une référence, ni exclure ses propres fichiers, ni rejeter une entrée apprise :",
            12, "doux")
    d.texte(470, 324, "ces trois éléments sont toujours lus sur la branche de base.", 12, "doux")
    return d


def base_apprise(c):
    d = Dessin(940, 310, "La base apprise", c)
    d.boite(18, 90, 190, 80, "Exécution des tests", "un appel révèle ce que la", "lecture ne voit pas")
    d.boite(268, 90, 200, 80, "pending", "à vérifier (GN003)", "ne bloque pas", couleur="ambre")
    d.boite(560, 30, 200, 70, "confirmed", "jugé comme le reste", "peut bloquer", couleur="rouge")
    d.boite(560, 160, 200, 70, "rejected", "ignoré,", "jamais réappris", couleur="vert")
    d.fleche((208, 130), (264, 130), accent=True)
    d.fleche((468, 112), (556, 70))
    d.fleche((468, 148), (556, 190))
    d.texte(514, 130, "vous décidez", 11, "doux")
    d.fleche((660, 30), (660, 14), (368, 14), (368, 86), pointille=True)
    d.texte(780, 62, "si la fonction", 11, "doux", ancre="start")
    d.texte(780, 78, "change, retour", 11, "doux", ancre="start")
    d.texte(780, 94, "à vérifier", 11, "doux", ancre="start")
    d.texte(470, 266, "La base ne fait qu'ajouter : elle ne retire jamais une alerte trouvée dans le code, et n'apprend rien",
            12, "doux")
    d.texte(470, 286, "des valeurs inventées ni des fichiers de test.", 12, "doux")
    return d


SCHEMAS = {"architecture": architecture, "parcours": parcours, "execution": execution, "verdict": verdict,
           "pull-request": pull_request, "base-apprise": base_apprise}

if __name__ == "__main__":
    for nom, fabrique in SCHEMAS.items():
        for suffixe, couleurs in THEMES.items():
            (OUTPUT / f"{nom}{suffixe}.svg").write_text(fabrique(couleurs).svg(), encoding="utf-8")
    print(f"{len(SCHEMAS)} schémas écrits (clairs et sombres) dans {OUTPUT.name}/")
