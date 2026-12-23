"""Translation catalogs and bundled JavaScript do not read as the team's JSON or source (#193)."""

import pytest

from codespyglass.analyzers.inventory import FileInventory
from codespyglass.file_classification import CATEGORY_LABELS, classify_file, counts_as_team_code
from codespyglass.insights.work_estimate import TOOL_GENERATED_TYPES
from codespyglass.languages.source_origin import classify_source_origin
from codespyglass.subprojects import build_project_composition


def file(path, language="unknown", loc=10, binary=False):
    return FileInventory(path, language, loc, 0, loc, 100, binary)


@pytest.mark.parametrize(
    ("path", "file_format"),
    [
        ("src/lib/i18n/locales/de-DE/translation.json", "JSON localization catalog"),
        ("src/lib/i18n/locales/ar/translation.json", "JSON localization catalog"),
        ("config/locales/fr.yml", "YAML localization catalog"),
        ("public/locales/en/common.json", "JSON localization catalog"),
        ("resources/lang/en.json", "JSON localization catalog"),
        ("app/translations/messages.toml", "TOML localization catalog"),
        ("I18N/en.JSON", "JSON localization catalog"),
        ("po/de.po", "Gettext catalog"),
        ("po/messages.pot", "Gettext template"),
        ("lib/l10n/app_en.arb", "Flutter ARB"),
        ("ios/en.lproj/Localizable.strings", "Apple strings"),
        ("Resources/de.xliff", "XLIFF"),
    ],
)
def test_translation_catalogs_get_their_own_category_and_format(path, file_format):
    selected = classify_file(file(path))
    assert selected.category == "localization_data"
    assert selected.category_label == CATEGORY_LABELS["localization_data"]
    assert selected.file_format == file_format


@pytest.mark.parametrize(
    ("path", "category"),
    [
        # Not in a localization folder: ordinary configuration and data.
        ("src/settings.json", "configuration_data"),
        ("data/translation.json", "configuration_data"),
        # Source code in a localization folder stays source code.
        ("src/lib/i18n/index.ts", "source_code"),
        ("resources/lang/en/messages.php", "source_code"),
        # Manifests and generated or vendored copies keep their stronger rule.
        ("packages/locales/package.json", "dependency_metadata"),
        ("node_modules/pkg/locales/en.json", "third_party"),
        ("dist/.next/locales/en.json", "generated_build"),
        ("docs/i18n/README.md", "documentation"),
        ("assets/locales/flag.png", "assets_binary"),
    ],
)
def test_other_purposes_in_or_near_localization_folders_are_unchanged(path, category):
    assert classify_file(file(path)).category == category


def test_localization_catalogs_leave_source_loc_and_form_their_own_language_row():
    items = [
        file(f"src/lib/i18n/locales/{locale}/translation.json", loc=6000)
        for locale in ("ar", "cs-CZ", "de-DE")
    ] + [
        file("src/routes/+page.svelte", "Svelte", loc=2000),
        file("backend/app.py", "Python", loc=1500),
        file("src/settings.json", loc=50),
    ]
    composition = build_project_composition(items)
    assert composition["loc"] == 21550  # raw totals are unchanged
    assert composition["source_loc"] == 3500
    categories = {row["category"]: row for row in composition["categories"]}
    assert categories["localization_data"]["files"] == 3
    assert categories["localization_data"]["loc"] == 18000
    assert categories["configuration_data"]["loc"] == 50
    languages = {row["language"]: row for row in composition["languages"]}
    assert languages["JSON localization catalog"]["loc"] == 18000
    assert languages["JSON"]["loc"] == 50


@pytest.mark.parametrize(
    "path",
    [
        "backend/open_webui/static/swagger-ui/swagger-ui-bundle.js",
        "public/js/main.bundle.js",
        "static/vendor.bundle.mjs",
        "web/public/App-Bundle.CJS",
        "web/app.Bundle.js",
    ],
)
def test_bundled_javascript_is_generated_not_team_source(path):
    origin, reason = classify_source_origin(path)
    assert origin == "generated"
    assert reason is not None and "bundle" in reason
    selected = classify_file(file(path, "JavaScript"))
    assert selected.category == "generated_build"
    assert selected.file_format == "JavaScript"
    assert not counts_as_team_code(path)


@pytest.mark.parametrize(
    "path",
    [
        "src/bundle.js",
        "src/bundler.js",
        "src/bundles/index.js",
        "src/rebundle.js",
        "src/cart/product-bundle.js",
        "scripts/create-bundle.js",
        "app/assets/javascripts/checkout-bundle.js",
    ],
)
def test_files_merely_mentioning_bundle_stay_project_source(path):
    assert classify_source_origin(path) == ("project", None)


@pytest.mark.parametrize(
    "path", ["src/lib/i18n/locales/de-DE/translation.json", "locales/en.jsonc", "i18n/fr.json5"]
)
def test_tool_generated_preset_still_covers_json_translation_catalogs(path):
    assert classify_file(file(path)).file_format in TOOL_GENERATED_TYPES


def test_gettext_catalogs_in_a_c_project_leave_source_loc():
    # Shaped like neovim/neovim (#218): src/po/*.po catalogs were 12.4% of the repo's LOC.
    catalogs = [
        file(f"src/po/{locale}.po", loc=5800) for locale in ("de", "fr", "ja", "zh_CN.UTF-8")
    ]
    items = catalogs + [
        file("src/po/nvim.pot", loc=5000),
        file("src/po/sjiscorr.c", "C", loc=100),
        file("src/nvim/main.c", "C", loc=9000),
        file("src/po/Makefile", loc=40),
    ]
    for item in catalogs:
        selected = classify_file(item)
        assert selected.category == "localization_data"
        assert selected.file_format == "Gettext catalog"
    assert classify_file(file("PO/FR.PO")).file_format == "Gettext catalog"
    composition = build_project_composition(items)
    assert composition["loc"] == 37340  # raw totals are unchanged
    assert composition["source_loc"] == 9100
    categories = {row["category"]: row for row in composition["categories"]}
    assert categories["localization_data"]["files"] == 5
    assert categories["localization_data"]["loc"] == 28200
    assert "unknown" not in categories
    languages = {row["language"]: row for row in composition["languages"]}
    assert languages["Gettext catalog"]["loc"] == 23200
    assert languages["Gettext template"]["loc"] == 5000
