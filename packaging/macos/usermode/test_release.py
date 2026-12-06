import base64
import unittest

import release


class EmbeddedFrontendTest(unittest.TestCase):
    def test_exact_asset_set_and_contents(self):
        files = {"/" + path.name: base64.b64encode(path.read_bytes()).decode()
                 for path in release.UI_FRONTEND.iterdir()}
        self.assertEqual(set(release.check_embedded_frontend(files)), set(files))
        for name, data in (("/main.js", b"legacy launcher"), ("/index.html", b"<p>legacy</p>"),
                           ("/style.css", b""), ("/legacy.js", b"")):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "embedded user-mode frontend asset"):
                release.check_embedded_frontend(dict(files, **{name: base64.b64encode(data).decode()}))
        del files["/main.js"]
        with self.assertRaisesRegex(ValueError, "set of embedded user-mode frontend assets"):
            release.check_embedded_frontend(files)
