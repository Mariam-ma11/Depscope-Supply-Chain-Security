import unittest,json,copy,time
from m3_p4_validate import inspect,MAX
SCAN='12345678-1234-1234-1234-123456789abc'
def fixture(n=3):
 return {'bomFormat':'CycloneDX','specVersion':'1.6','metadata':{'component':{'bom-ref':'root'}},'components':[{'bom-ref':str(i),'name':str(i),'purl':'pkg:npm/p'+str(i)} for i in range(n)],'dependencies':[{'ref':'root','dependsOn':['0']}] + [{'ref':str(i),'dependsOn':[str(i+1)]} for i in range(n-1)]}
def raw(d):return json.dumps(d).encode()
class Tests(unittest.TestCase):
 def test_graph(self):
  d=fixture();d['dependencies'] += [{'ref':'2','dependsOn':['root','0','0']}];s=inspect(raw(d));self.assertEqual((s['direct'],s['transitive'],s['edges']),(1,2,5))
 def test_unknown_root(self):
  d=fixture();d['metadata']={};d['dependencies']=d['dependencies'][1:];self.assertIsNone(inspect(raw(d))['direct'])
 def test_duplicate_purl(self):
  d=fixture();d['components'][1]['purl']=d['components'][0]['purl'];self.assertEqual(inspect(raw(d))['unique_purls'],2)
 def test_invalid(self):
  for mutate in [lambda d:d.update(bomFormat='SPDX'),lambda d:d['components'].append(d['components'][0]),lambda d:d['dependencies'][0].update(dependsOn=['missing']),lambda d:d['components'][0].update(purl='bad'),lambda d:d.update(components=None)]:
   d=fixture();mutate(d)
   with self.assertRaises(ValueError):inspect(raw(d))
 def test_limits(self):
  for b in [b'{',b' '* (MAX+1)]:
   with self.assertRaises(ValueError):inspect(b)
 def test_api(self):
  b=raw(fixture());s=inspect(b);a={'scan_id':SCAN,'documents':[{'scan_id':SCAN,'format':'cyclonedx-json','spec_version':'1.6','sha256':s['sha256'],'relative_path':SCAN+'/bom.cdx.json'}],'components':[{'id':str(i),'scan_id':SCAN,'purl':'pkg:npm/p'+str(i)} for i in range(3)]};self.assertTrue(inspect(b,a,SCAN)['api_checked'])
  for mutate in [lambda x:x.update(scan_id='other'),lambda x:x['documents'][0].update(sha256='bad'),lambda x:x['components'][0].update(scan_id='other'),lambda x:x['components'].pop(),lambda x:x['components'].append(x['components'][0])]:
   c=copy.deepcopy(a);mutate(c)
   with self.assertRaises(ValueError):inspect(b,c,SCAN)
 def test_large(self):
  s=inspect(raw(fixture(5000)));self.assertEqual(s['transitive'],4999)
if __name__=='__main__':unittest.main()
