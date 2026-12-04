# Contribuer

## Mise en place

```bash
python3.12 -m venv .venv
```

```bash
.venv/bin/pip install -e '.[dev,demo]'
```

## Les contrôles à passer

Ils sont rejoués par la CI.

```bash
.venv/bin/ruff check .
```

```bash
.venv/bin/mypy
```

```bash
.venv/bin/coverage run -m pytest -q && .venv/bin/coverage report
```

La couverture doit rester d'au moins 90 %.

## Règles de conception

1. **Les analyseurs rapportent des faits, ils ne jugent pas.** Une gravité se décide
   dans `rules.yaml`, jamais dans le code d'analyse.
2. **Un paramètre non résolu n'est jamais déclaré conforme.** En cas de doute : « à vérifier ».
3. **Aucun octet d'une clé privée ne sort d'un analyseur.**
4. **Une analyse impossible n'est jamais une réussite** (code de sortie 2).
5. **Tout texte venant du projet analysé est échappé** dans chaque rapport.

## Ajouter la reconnaissance d'une API

1. Ajoutez un gestionnaire dans `analyzers/python_analyzer.py`.
2. Ajoutez une entrée dans `tests/test_api_verdicts.py` : le verdict est **figé**, donc
   relisez-le avant de l'écrire. Ajoutez aussi un cas piège (un nom qui ressemble).
3. Si l'API est difficile à écrire de plusieurs façons, ajoutez-la à `CASES` dans
   `tests/test_metamorphic.py` : huit écritures du même appel doivent donner le même verdict.
4. Mesurez l'effet : `python benchmarks/evaluate_corpus.py`.

## Ajouter ou modifier une règle

Modifiez `src/cbomscan/data/rules.yaml` (l'ordre compte : la première règle qui
correspond l'emporte), puis :

```bash
.venv/bin/python scripts/build_rules_doc.py
```

`tests/test_api_verdicts.py` vérifie qu'aucune règle n'est du code mort.

## Données de test

`benchmarks/corpus/` est volontairement écrit avec des cas piégeux, dont des cas que
l'outil ne sait pas détecter. **Ne le « corrigez » pas** avec un formateur ou un lint.

## Tests de propriétés

Ils sont déterministes par défaut. Pour explorer davantage :

```bash
CBOM_FUZZ_EXAMPLES=5000 .venv/bin/pytest tests/test_properties.py -q
```

## Commits

Une ligne de résumé à l'impératif, puis un corps qui explique **pourquoi**.
