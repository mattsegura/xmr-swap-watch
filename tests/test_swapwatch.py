import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import swapwatch as sw  # noqa: E402

FIX = pathlib.Path(__file__).parent / "fixtures"


class OfflineChain(sw.Chain):
    def __init__(self):
        super().__init__("Bitcoin", "BTC", "http://offline", "https://mempool.space")

    def tx(self, txid):
        return sw.Tx.from_hex((FIX / f"{txid}.hex").read_text().strip())


REDEEM = "206912a03eb71d4fb00988b491872b20b1097e97713535743ba231b81b2759cb"
REDEEM_LOCK = "ef3c50ab11a1def82d46bad3aca2e5fbfcee6887fe90c94878646e375615537e"
LOCK = "25ddd7874ebaa42afc60d108f0e2a20f43e595461d28b24ed7abf51bf06b2db6"
CANCEL = "b0a7405240eafd92a49d47dba4f8ac6a24ad25110ace3d03ef2d7541d13c6a50"
PARTIAL = "a7cbcfd513bfe8d697b42331e32081d85afbdb3b445c0bc5535c1269f700eca2"
RECLAIM = "7819f0d493fb05c624c3de48ded86790a6e38925fb8a42da289bd7b79be6dcc7"


class TestSwapwatch(unittest.TestCase):
    def setUp(self):
        self.chain = OfflineChain()
        self.clf = sw.SwapClassifier(self.chain)

    def ev(self, txid):
        (e,) = self.clf.events([self.chain.tx(txid)])
        return e

    def test_txid_roundtrip(self):
        for p in FIX.glob("*.hex"):
            self.assertEqual(sw.Tx.from_hex(p.read_text().strip()).txid, p.stem)

    def test_script_fingerprint(self):
        a, b = b"\x02" + b"\x11" * 32, b"\x03" + b"\x22" * 32
        self.assertTrue(sw.is_swap_witness_script(b"\x21" + a + b"\xad\x21" + b + b"\xac"))
        lightning = b"\x52\x21" + a + b"\x21" + b + b"\x52\xae"
        self.assertFalse(sw.is_swap_witness_script(lightning))

    def test_lock_is_not_an_event(self):
        self.assertEqual(self.clf.events([self.chain.tx(LOCK)]), [])

    def test_redeem(self):
        e = self.ev(REDEEM)
        self.assertEqual((e.step, e.lock_txid, e.amount_sats), ("redeem", REDEEM_LOCK, 19_960_000))
        self.assertTrue(e.completed)

    def test_cancel_chain(self):
        self.assertEqual(self.ev(CANCEL).step, "cancel")
        self.assertEqual(self.ev(PARTIAL).step, "partial_refund")
        r = self.ev(RECLAIM)
        self.assertEqual((r.step, r.lock_txid, r.amount_sats), ("reclaim", LOCK, 88_944_524))

    def test_post_format(self):
        text = sw.format_post(self.ev(REDEEM), self.chain, 1 / 0.00786, "Kraken XMRXBT 0.007860")
        self.assertIn(REDEEM, text)
        self.assertIn("0.19960000 BTC", text)
        self.assertIn("25.3944 XMR", text)
        self.assertNotIn("http", text)  # X charges $0.20 for posts with URLs vs $0.015
        self.assertLessEqual(len(text), 280)

    def test_oauth_header_shape(self):
        h = sw.XNotifier("ck", "cs", "at", "ats")._auth_header("POST", sw.XNotifier.URL)
        for k in ("oauth_consumer_key", "oauth_signature", "oauth_token", 'oauth_signature_method="HMAC-SHA1"'):
            self.assertIn(k, h)


if __name__ == "__main__":
    unittest.main()
