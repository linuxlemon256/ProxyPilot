import string
import sys
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from i18n import (
    DEFAULT_LANGUAGE,
    LANGUAGES,
    TRANSLATIONS,
    normalize_language,
    translate,
)


def placeholders(text: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


class TranslationTableTests(unittest.TestCase):
    def test_exposes_five_languages(self):
        self.assertEqual(len(LANGUAGES), 5)

    def test_every_language_has_the_same_keys(self):
        base = set(TRANSLATIONS[DEFAULT_LANGUAGE])
        for code, _name in LANGUAGES:
            with self.subTest(language=code):
                self.assertEqual(set(TRANSLATIONS[code]), base)

    def test_placeholders_match_english(self):
        base = TRANSLATIONS[DEFAULT_LANGUAGE]
        for code, _name in LANGUAGES:
            for key, text in TRANSLATIONS[code].items():
                with self.subTest(language=code, key=key):
                    self.assertEqual(placeholders(text), placeholders(base[key]))


class LanguageTests(unittest.TestCase):
    def test_normalizes_common_codes(self):
        self.assertEqual(normalize_language("zh-CN"), "zh_CN")
        self.assertEqual(normalize_language("zh_TW"), "zh_CN")
        self.assertEqual(normalize_language("es_ES"), "es")
        self.assertEqual(normalize_language("ja_JP"), "ja")

    def test_falls_back_to_english(self):
        self.assertEqual(normalize_language("fr"), "en")
        self.assertEqual(normalize_language(""), "en")
        self.assertEqual(normalize_language(None), "en")

    def test_translate_formats_parameters(self):
        self.assertIn("17890", translate("en", "msg_local_port_in_use", port=17890))
        self.assertIn("17890", translate("zh_CN", "msg_local_port_in_use", port=17890))

    def test_translate_falls_back_for_unknown_key(self):
        self.assertEqual(translate("zh_CN", "missing-key"), "missing-key")


if __name__ == "__main__":
    unittest.main()
