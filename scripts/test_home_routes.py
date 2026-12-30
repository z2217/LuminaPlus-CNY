import unittest
from home_routes import decide

GATE = '192.168.1.1'
ASN = {'1.1.1.1':4134,'2.2.2.2':4134,'3.3.3.3':4837}
def sample(*path, access='1.1.1.1', reached=True, gateway=GATE):
    hops=[(1,gateway)]
    if access:
        hops.append((4,access))
    return (hops+list(enumerate(path,7)),reached)

class HomeRoutes(unittest.TestCase):
    def test_mixed(self):
        a=sample('2.2.2.2','59.43.1.2')
        b=sample('2.2.2.2')
        self.assertEqual(decide([a,a,b],ASN,GATE),'CN2')
        self.assertIsNone(decide([a,b,b],ASN,GATE))
        self.assertEqual(decide([b,b,sample()],ASN,GATE),'163')

    def test_telecom_handoff(self):
        path=sample('2.2.2.2','59.43.1.1','59.43.2.2','2.2.2.2')
        self.assertEqual(decide([path,path,sample('2.2.2.2')],ASN,GATE),'CN2')
        other=sample('59.43.1.1','3.3.3.3')
        self.assertEqual(decide([other]*3,ASN,GATE),'4837')

    def test_missing(self):
        self.assertIsNone(decide([sample('59.43.1.2','59.43.1.3'),sample(),sample()],ASN,GATE))
        self.assertIsNone(decide([sample('2.2.2.2',reached=False)]*3,ASN,GATE))
        self.assertIsNone(decide([sample('2.2.2.2',gateway='192.168.9.9')]*3,ASN,GATE))

    def test_access(self):
        hidden=sample('59.43.1.2',access=None)
        self.assertIsNone(decide([hidden]*3,ASN,GATE))
        self.assertEqual(decide([hidden,hidden,sample('59.43.2.1')],ASN,GATE),'CN2')
        self.assertIsNone(decide([hidden,hidden,sample(access='3.3.3.3')],ASN,GATE))
