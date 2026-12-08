#!/usr/bin/env bash
# Contrôle de Pull Request : compare la tête à la branche de base.
#
# Variables : SCAN_PATH (défaut "."), BASE_SHA, REPORT_DIR (défaut cbom-reports),
#             STRICT_PQC (true/false), MIN_SCORE, FAIL_ON_INCOMPLETE (true/false),
#             EXECUTE (true/false, défaut true), TEST_COMMAND (facultatif)
#
# Sécurité : la baseline, la configuration ET la base apprise viennent de la branche de
# base. Une Pull Request ne peut donc ni se créer une baseline, ni exclure ses fichiers,
# ni rejeter une entrée apprise.
set -uo pipefail

SCAN_PATH="${SCAN_PATH:-.}"
REPORT_DIR="${REPORT_DIR:-cbom-reports}"
BASE_SHA="${BASE_SHA:-}"
STRICT_PQC="${STRICT_PQC:-false}"
MIN_SCORE="${MIN_SCORE:-}"
FAIL_ON_INCOMPLETE="${FAIL_ON_INCOMPLETE:-false}"
EXECUTE="${EXECUTE:-true}"
TEST_COMMAND="${TEST_COMMAND:-}"

die() { echo "cbom-scan : $*" >&2; exit 2; }

case "$SCAN_PATH" in
  /*|-*|..|../*|*/..|*/../*) die "SCAN_PATH doit être un chemin relatif au dépôt" ;;
esac
command -v cbom-scan >/dev/null || die "cbom-scan introuvable"
[ -e "$SCAN_PATH" ] || die "chemin introuvable : $SCAN_PATH"
[ -L "$SCAN_PATH" ] && die "SCAN_PATH ne doit pas être un lien symbolique"
mkdir -p "$REPORT_DIR" || die "impossible de créer $REPORT_DIR"

options=()
[ "$STRICT_PQC" = "true" ] && options+=(--strict-pqc)
[ -n "$MIN_SCORE" ] && options+=(--min-score "$MIN_SCORE")
# La base et la tête sont analysées de la même façon, sinon la comparaison n'a pas de sens.
# Les tests tournent toujours dans un conteneur sans réseau, jamais sur la machine.
execution=()
if [ "$EXECUTE" != "true" ]; then
  execution=(--static-only)
elif [ -n "$TEST_COMMAND" ]; then
  execution=(--execute "$TEST_COMMAND")
fi
[ "$FAIL_ON_INCOMPLETE" = "true" ] && head_only=(--fail-on-incomplete) || head_only=()

work=""
cleanup() {
  if [ -n "$work" ]; then
    git worktree remove --force "$work/base" >/dev/null 2>&1
    rm -rf "$work"
  fi
}
trap cleanup EXIT

if [ -n "$BASE_SHA" ]; then
  [[ "$BASE_SHA" =~ ^[0-9a-fA-F]{7,64}$ ]] || die "BASE_SHA invalide"
  work="$(mktemp -d)" || die "mktemp a échoué"
  git -c core.hooksPath=/dev/null worktree add --quiet --detach "$work/base" "$BASE_SHA" \
    || die "commit de base introuvable (utiliser fetch-depth: 0)"

  config=(--no-config)
  if [ -f "$work/base/.cbomscan.yml" ] && [ ! -L "$work/base/.cbomscan.yml" ]; then
    cp "$work/base/.cbomscan.yml" "$work/config.yml" || die "copie de la configuration impossible"
    config=(--config "$work/config.yml")
  fi
  options+=("${config[@]}")

  : > "$work/learned.yml" || die "écriture impossible dans $work"
  if [ -f "$work/base/$SCAN_PATH/cbom-learned.yml" ] && [ ! -L "$work/base/$SCAN_PATH/cbom-learned.yml" ]; then
    cp "$work/base/$SCAN_PATH/cbom-learned.yml" "$work/learned.yml" || die "copie de la base apprise impossible"
  fi
  execution+=(--learned "$work/learned.yml" --no-learn)

  if [ -e "$work/base/$SCAN_PATH" ] && [ ! -L "$work/base/$SCAN_PATH" ]; then
    cbom-scan "$work/base/$SCAN_PATH" "${config[@]}" ${execution[@]+"${execution[@]}"} --no-cbom \
      --write-baseline "$work/baseline.json" >/dev/null \
      || die "l'analyse de la branche de base a échoué"
    options+=(--baseline "$work/baseline.json")
  else
    echo "cbom-scan : $SCAN_PATH n'existe pas sur la base, tout est considéré comme nouveau."
  fi
fi

cbom-scan "$SCAN_PATH" ${options[@]+"${options[@]}"} ${execution[@]+"${execution[@]}"} \
  ${head_only[@]+"${head_only[@]}"} \
  --cbom "$REPORT_DIR/cbom.json" \
  --sarif "$REPORT_DIR/cbom.sarif" \
  --markdown "$REPORT_DIR/comment.md" \
  --json-out "$REPORT_DIR/report.json" \
  --html "$REPORT_DIR/report.html"
exit $?
