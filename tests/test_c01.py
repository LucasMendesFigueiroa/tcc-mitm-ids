import hashlib
import io
import unittest
from unittest.mock import patch
from src.mitm_ids.sources import verified, ALLOWED, SCOPE


class Admission(unittest.TestCase):
    def setUp(self):
        self.entry = dict(id="A-PC", caminho=ALLOWED["A-PC"][0], perfil="AP",
                          origem="AWID3", bytes=3, permissao=SCOPE,
                          sha256=hashlib.sha256(b"abc").hexdigest())

    def check_open(self, data):
        with patch("pathlib.Path.open", return_value=io.BytesIO(data)), \
             patch("pathlib.Path.is_file", return_value=True), \
             patch("pathlib.Path.resolve", lambda x: x), \
             patch("pathlib.Path.is_symlink", return_value=False), \
             patch("os.path.isjunction", return_value=False):
            with verified(self.entry) as stream:
                return stream.read()

    def test_valid(self):
        self.assertEqual(self.check_open(b"abc"), b"abc")

    def test_wrong_hash(self):
        with self.assertRaisesRegex(ValueError, "hash_divergente"):
            self.check_open(b"abd")

    def test_no_permission_no_open(self):
        self.entry.pop("permissao")
        with patch("pathlib.Path.open") as opened:
            with self.assertRaisesRegex(PermissionError, "permissao_ausente"):
                with verified(self.entry):
                    self.fail()
            opened.assert_not_called()

    def test_other_path_no_open(self):
        self.entry["caminho"] = "fora.csv"
        with patch("pathlib.Path.open") as opened:
            with self.assertRaisesRegex(PermissionError, "fora_da_lista"):
                with verified(self.entry):
                    self.fail()
            opened.assert_not_called()
