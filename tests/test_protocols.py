import unittest
from datetime import datetime, timedelta, timezone
from app.protocols import PROTOCOLS, SINGBOX_PROTOCOLS, generate_protocol_credentials, build_singbox_inbounds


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

    def test_all_singbox_protocols_build_separate_inbounds(self):
        credentials = generate_protocol_credentials()
        selected = list(SINGBOX_PROTOCOLS)
        user = {
            "id": 7, "name": "test", "email": "test@nodemanager",
            "uuid": "11111111-1111-4111-8111-111111111111", "enabled": 1,
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
            "protocols_json": __import__("json").dumps(selected),
            "ports_json": __import__("json").dumps({p: 21000+i for i,p in enumerate(selected)}),
            **credentials,
        }
        result = build_singbox_inbounds([user], "/cert.pem", "/key.pem", "example.com")
        self.assertEqual([x["type"] for x in result], selected)
        self.assertEqual(len({x["listen_port"] for x in result}), len(selected))
        self.assertTrue(all(x["tls"]["enabled"] for x in result if x["type"] != "shadowtls"))
        self.assertEqual(next(x for x in result if x["type"] == "shadowtls")["version"], 3)


if __name__ == "__main__":
    unittest.main()
