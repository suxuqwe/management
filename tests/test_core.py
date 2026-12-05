import os, tempfile, json, unittest
from datetime import datetime, timedelta, timezone
TMP=tempfile.TemporaryDirectory()
os.environ["DATABASE"]=TMP.name+"/db.sqlite"
os.environ["XRAY_SHARED"]=TMP.name+"/shared"
os.environ["SINGBOX_SHARED"]=TMP.name+"/singbox"
from app.core import build_config, make_links, reality_keys, allocate_ports, generate_ss_password, SS_METHODS

class CoreTests(unittest.TestCase):
 def setUp(self):
  self.user={"id":1,"name":"test-user","uuid":"11111111-1111-4111-8111-111111111111","email":"test@nodemanager","ss_password":"test-secret","enabled":1,"expires_at":(datetime.now(timezone.utc)+timedelta(days=1)).isoformat(),"ports_json":json.dumps({"vless":23451,"vmess":23452,"ss":23453})}
 def test_reality_keys_are_persistent(self):
  self.assertEqual(reality_keys(),reality_keys())
 def test_three_protocols_have_independent_ports_and_links(self):
  info=build_config([self.user])
  with open(TMP.name+"/shared/config.json") as f: cfg=json.load(f)
  self.assertEqual([x["protocol"] for x in cfg["inbounds"]],["vless","vmess","shadowsocks"])
  self.assertEqual([x["port"] for x in cfg["inbounds"]],[23451,23452,23453])
  self.assertEqual(cfg["inbounds"][0]["streamSettings"]["security"],"reality")
  links=make_links(self.user,"127.0.0.1",info)
  self.assertEqual(len(links),3)
  self.assertIn(":23451?",links[0])
  self.assertTrue(links[1].startswith("vmess://"))
  self.assertTrue(links[2].startswith("ss://"))
 def test_all_six_shadowsocks_ciphers_generate_valid_passwords(self):
  for method in SS_METHODS:
   password=generate_ss_password(method)
   self.assertTrue(password)
   self.user["ss_method"]=method
   self.user["ss_password"]=password
   info=build_config([self.user])
   with open(TMP.name+"/shared/config.json") as f: cfg=json.load(f)
   ss=next(x for x in cfg["inbounds"] if x["protocol"]=="shadowsocks")
   self.assertEqual(ss["settings"]["method"],method)
   self.assertEqual(ss["settings"]["password"],password)
   link=make_links(self.user,"127.0.0.1",info)[2]
   self.assertTrue(link.startswith("ss://"))
 def test_custom_ports_reject_duplicates_and_out_of_range(self):
  with self.assertRaises(ValueError): allocate_ports(custom={"vless":1234,"vmess":1234,"ss":1235})
  with self.assertRaises(ValueError): allocate_ports(custom={"vless":0,"vmess":1235,"ss":1236})
 def test_random_ports_are_unique(self):
  ports=allocate_ports()
  self.assertEqual(set(ports),{"vless","vmess","ss"})
  self.assertEqual(len(set(ports.values())),3)
  self.assertTrue(all(10000<=p<=65535 for p in ports.values()))

if __name__=="__main__": unittest.main()
