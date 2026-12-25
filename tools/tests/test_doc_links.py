"""Unit tests for repository Markdown link and anchor validation."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import doc_links as links


class LocalLinksTest(unittest.TestCase):
    def test_examples_and_urls(self):
        text = """[file](../a.md#heading) [external](https://example.test/no)
`[inline](missing)`
```md
[example](missing)
```
~~~
[example](missing)
~~~
[reference]: <a b.md>
![image](image.png)
"""
        self.assertEqual(
            list(links.destinations(text)),
            [
                "../a.md#heading",
                "https://example.test/no",
                "a b.md",
                "image.png",
            ],
        )

    def test_resolution_and_missing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "a b.md").write_text("# Heading\n", encoding="utf-8")
            (root / "docs/page.md").write_text(
                "# Heading\n\n"
                "[relative](../a%20b.md#heading) [root](/a%20b.md) "
                "[anchor](#heading) [broken](missing.md) [url](https://example.test/no)",
                encoding="utf-8",
            )
            self.assertEqual(
                list(links.missing_links(root, ["docs/page.md", "deleted.md"])),
                ["docs/page.md: missing missing.md"],
            )

    def test_missing_duplicate_unicode_and_html_anchors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target.md").write_text(
                "# Intro\n\n## Section\n\n## Section\n\n## 配置\n\n<a id=\"custom-id\"></a>\n",
                encoding="utf-8",
            )
            (root / "page.md").write_text(
                "[ok1](target.md#section) "
                "[ok2](target.md#section-1) "
                "[ok3](target.md#配置) "
                "[ok4](target.md#custom-id) "
                "[bad-cross](target.md#missing-section) "
                "[bad-local](#nonexistent)\n",
                encoding="utf-8",
            )
            self.assertEqual(
                list(links.missing_links(root, ["page.md"])),
                [
                    "page.md: missing anchor target.md#missing-section",
                    "page.md: missing anchor #nonexistent",
                ],
            )


if __name__ == "__main__":
    unittest.main()
