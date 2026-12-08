"""La documentation des règles correspond à la politique appliquée."""

import importlib.util

from conftest import ROOT


def test_rules_documentation_is_up_to_date():
    spec = importlib.util.spec_from_file_location("rules_doc", ROOT / "scripts" / "build_rules_doc.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (ROOT / "docs" / "rules.md").read_text(encoding="utf-8") == module.render()
