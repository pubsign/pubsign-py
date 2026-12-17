"""Conformance test runner executing conformance/vectors.json against Python pubsign."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

PKG_ROOT = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from pubsign import check_official_contact, check_pubsign_response


class PubsignConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        vectors_file = REPO_ROOT / "conformance" / "vectors.json"
        cls.suite = json.loads(vectors_file.read_text(encoding="utf-8"))

    def _run_vector(self, vec_id: str) -> None:
        vec = next(v for v in self.suite["vectors"] if v["id"] == vec_id)
        if vec["check_type"] == "official_contact":
            res = check_official_contact(
                target_domain=vec["target_domain"],
                signer_domain=vec["domain"],
                dns_txt=vec["dns_txt"],
                dns_cname=vec["dns_cname"],
                jwks_doc=vec["jwks_doc"],
                authority=vec["authority"],
                path=vec["path"],
                headers=vec["headers"],
                body=vec["body"],
                now=vec["now"],
            )
        else:
            res = check_pubsign_response(
                domain=vec["domain"],
                dns_txt=vec["dns_txt"],
                dns_cname=vec["dns_cname"],
                jwks_doc=vec["jwks_doc"],
                authority=vec["authority"],
                path=vec["path"],
                headers=vec["headers"],
                body=vec["body"],
                now=vec["now"],
            )

        self.assertEqual(res["ok"], vec["expected_ok"], f"{vec_id} unexpected result: {res}")
        if not vec["expected_ok"]:
            self.assertEqual(
                res.get("error"),
                vec["expected_error"],
                f"{vec_id} expected error {vec['expected_error']}, got {res.get('error')}",
            )

    def test_pos_01(self) -> None:
        self._run_vector("POS-01")

    def test_pos_02(self) -> None:
        self._run_vector("POS-02")

    def test_neg_01(self) -> None:
        self._run_vector("NEG-01")

    def test_neg_02(self) -> None:
        self._run_vector("NEG-02")

    def test_neg_03(self) -> None:
        self._run_vector("NEG-03")

    def test_neg_04(self) -> None:
        self._run_vector("NEG-04")

    def test_neg_05(self) -> None:
        self._run_vector("NEG-05")

    def test_neg_06(self) -> None:
        self._run_vector("NEG-06")

    def test_neg_07(self) -> None:
        self._run_vector("NEG-07")

    def test_neg_08(self) -> None:
        self._run_vector("NEG-08")


if __name__ == "__main__":
    unittest.main()
