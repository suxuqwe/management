import unittest
from app.protocols import PROTOCOLS, SINGBOX_PROTOCOLS, generate_protocol_credentials


class ProtocolCatalogTests(unittest.TestCase):
    def test_requested_protocols_are_catalogued(self):
        expected = {"vless", "vmess", "shadowsocks", "trojan",
                    "hysteria2", "tuic", "anytls", "naive", "shadowtls"}
        self.assertTrue(expected.issubset(PROTOCOLS))
        self.assertEqual(set(SINGBOX_PROTOCOLS),
                         {"hysteria2", "tuic", "anytls", "naive", "shadowtls"})

    def test_singbox_credentials_are_independent(self):
        a = generate_protocol_credentials()
        b = generate_protocol_credentials()
        self.assertEqual(set(a), set(b))
        self.assertTrue(all(a[k] and b[k] and a[k] != b[k] for k in a))


if __name__ == "__main__":
    unittest.main()
