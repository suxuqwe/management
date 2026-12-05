import os, tempfile, json, unittest
from datetime import datetime, timedelta, timezone
TMP=tempfile.TemporaryDirectory()
os.environ['DATABASE']=TMP.name+'/db.sqlite'
os.environ['XRAY_SHARED']=TMP.name+'/shared'
from app.core import build_config, make_links, reality_keys
class CoreTests(unittest.TestCase):
 def test_reality_keys_are_persistent(self):
  self.assertEqual(reality_keys(),reality_keys())
 def test_three_protocols_and_links(self):
  user={'id':1,'name':'test-user','uuid':'11111111-1111-4111-8111-111111111111','email':'test@nodemanager','ss_password':'test-secret','enabled':1,'expires_at':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat()}
  info=build_config([user])
  with open(TMP.name+'/shared/config.json') as f: cfg=json.load(f)
  self.assertEqual([x['protocol'] for x in cfg['inbounds']],['vless','vmess','shadowsocks'])
  self.assertEqual(cfg['inbounds'][0]['streamSettings']['realitySettings']['shortIds'][0],info['short_id'])
  links=make_links(user,'127.0.0.1',info)
  self.assertEqual(len(links),3)
  self.assertIn('security=reality',links[0])
  self.assertTrue(links[1].startswith('vmess://'))
  self.assertTrue(links[2].startswith('ss://'))
if __name__=='__main__': unittest.main()
