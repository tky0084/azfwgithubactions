import sys,unittest,json
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import check_restricted,check_ip
from common import values
class Tests(unittest.TestCase):
    def test_sample(self):
        r=json.loads(Path(__file__).with_name('request.json').read_text())
        for k in ('source_ip','destination_ip','destination_fqdn','port_net'): r[k]=values(r[k])
        s={'checks':[],'source_subnets':['PrivateSubnet'],'destination_subnets':[]}
        check_restricted.run(s,r)
        self.assertEqual(s['decision'],'ESCALATE'); self.assertEqual(s['policy_target'],'PARENT')
        self.assertEqual([x['result'] for x in s['checks']],['OK','NG','OK','OK','NG','NG'])
    def test_all_ips(self):
        v=[{'addressSpace':{'addressPrefixes':['10.0.0.0/16']},'subnets':[{'name':'PrivateSubnet','addressPrefix':'10.0.0.0/24'}]}]
        s={'checks':[]}
        with patch.object(check_ip,'az',return_value=v):
            ok,names=check_ip.inspect(s,'IP','id',['10.0.0.1','10.1.0.1','10.0.0.2'])
        self.assertFalse(ok); self.assertEqual(len(s['checks']),3)
if __name__=='__main__': unittest.main()
