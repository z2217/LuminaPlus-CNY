import unittest
from offline_routes import parse,identify,consensus

class TestRoutes(unittest.TestCase):
    def test_target_required_and_excluded(self):
        self.assertEqual(parse(' 1  1.1.1.1 1 ms\n 2  8.8.8.8 4 ms','8.8.8.8'), ([[1,['1.1.1.1']]],True))
        for trace in (' 2  8.8.8.80 4 ms',' 2  8.8.8.8 !X',' 2  * * *'):
            self.assertFalse(parse(trace,'8.8.8.8')[1])

    def test_handoff(self):
        hops=[(4,['1.1.1.1']),(5,['59.43.1.1']),(6,['8.8.8.8'])]
        geo={'59.43.1.1':'CN','8.8.8.8':'CN'}
        self.assertEqual(identify(hops,{'1.1.1.1':4134,'8.8.8.8':4134},geo),'CN2')
        self.assertEqual(identify(hops,{'1.1.1.1':9929},geo),'9929')
        self.assertIsNone(identify(hops,{},{}))
        self.assertIsNone(identify([(1,['1.1.1.1','8.8.8.8'])],{'1.1.1.1':4134,'8.8.8.8':4837},geo))

    def test_votes(self):
        rows=[('bj','9929'),('bj','9929'),('sh','4837')]
        self.assertIsNone(consensus(rows))
        rows.append(('gd','9929'))
        self.assertEqual(consensus(rows),'9929')
        rows.append(('gd','4837'))
        self.assertIsNone(consensus(rows))

if __name__=='__main__':
    unittest.main()

