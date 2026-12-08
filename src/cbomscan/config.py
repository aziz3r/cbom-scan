"""Fichier de configuration facultatif : .cbomscan.yml"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CONFIG_NAME = ".cbomscan.yml"


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    exclude: list[str] = field(default_factory=list)
    strict_pqc: bool = False
    min_score: int | None = None
    fail_on_incomplete: bool = False
    max_file_mb: int | None = None
    disabled_rules: list[str] = field(default_factory=list)
    # Inégalité de Mosca : X (durée de confidentialité) + Y (durée de migration)
    # > Z (années avant un ordinateur quantique pertinent) => agir maintenant.
    # Z est une HYPOTHÈSE de l'organisation, pas une prévision.
    data_lifetime_years: int | None = None
    migration_years: int = 5
    quantum_horizon_years: int = 10
    lifetime_overrides: list[tuple[str, int]] = field(default_factory=list)
    source: str | None = None


_KEYS = {"exclude", "strict_pqc", "min_score", "disabled_rules", "mosca", "fail_on_incomplete", "max_file_mb"}
_MOSCA_KEYS = {"data_lifetime_years", "migration_years", "quantum_horizon_years", "paths"}


def _integer(value: Any, name: str, low: int = 0, high: int = 200) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ConfigError(f"{name} doit être un entier entre {low} et {high}")
    return value


def _strings(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{name} doit être une liste de chaînes")
    return value


def load_config(path: Path | None) -> Config:
    if path is None:
        return Config()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigError(f"configuration illisible ({path}) : {error}") from error
    if not isinstance(data, dict):
        raise ConfigError("la configuration doit être un dictionnaire YAML")
    unknown = set(data) - _KEYS
    if unknown:  # une faute de frappe ne doit pas désactiver un contrôle en silence
        raise ConfigError(f"clés inconnues : {', '.join(sorted(map(str, unknown)))}")

    config = Config(source=str(path))
    config.exclude = _strings(data.get("exclude", []), "exclude")
    config.disabled_rules = _strings(data.get("disabled_rules", []), "disabled_rules")
    strict = data.get("strict_pqc", False)
    if not isinstance(strict, bool):
        raise ConfigError("strict_pqc doit valoir true ou false")
    config.strict_pqc = strict
    incomplete = data.get("fail_on_incomplete", False)
    if not isinstance(incomplete, bool):
        raise ConfigError("fail_on_incomplete doit valoir true ou false")
    config.fail_on_incomplete = incomplete
    if data.get("max_file_mb") is not None:
        config.max_file_mb = _integer(data["max_file_mb"], "max_file_mb", 1, 50)
    if data.get("min_score") is not None:
        config.min_score = _integer(data["min_score"], "min_score", 0, 100)

    mosca = data.get("mosca") or {}
    if not isinstance(mosca, dict) or set(mosca) - _MOSCA_KEYS:
        raise ConfigError(f"mosca n'accepte que : {', '.join(sorted(_MOSCA_KEYS))}")
    if mosca.get("data_lifetime_years") is not None:
        config.data_lifetime_years = _integer(mosca["data_lifetime_years"], "data_lifetime_years")
    config.migration_years = _integer(mosca.get("migration_years", 5), "migration_years")
    config.quantum_horizon_years = _integer(
        mosca.get("quantum_horizon_years", 10), "quantum_horizon_years")
    for entry in mosca.get("paths", []) or []:
        if not isinstance(entry, dict) or set(entry) != {"path", "data_lifetime_years"}:
            raise ConfigError("chaque entrée de mosca.paths exige path et data_lifetime_years")
        config.lifetime_overrides.append(
            (str(entry["path"]), _integer(entry["data_lifetime_years"], "data_lifetime_years")))
    return config
