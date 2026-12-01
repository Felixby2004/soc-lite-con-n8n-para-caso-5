"""Synthetic unit fixtures only: never publish these as measurements."""
import csv
from pathlib import Path
import tempfile
import unittest
from summarize import summarize

class SummaryTests(unittest.TestCase):
    def test_nearest_rank_errors_window_and_precheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'fixture.jtl'
            with path.open('w',newline='',encoding='utf-8') as f:
                w=csv.DictWriter(f,fieldnames=['label','timeStamp','elapsed','success'])
                w.writeheader()
                w.writerow(dict(label='PRECHECK_HTTP',timeStamp=0,elapsed=9999,success='true'))
                for i in range(1,101):
                    w.writerow(dict(label='TEST_FIXTURE',timeStamp=i*1000,elapsed=i,success='false' if i==100 else 'true'))
            result=summarize(path)[0]
            self.assertEqual(result['samples'],100)
            self.assertEqual(result['p95_ms'],95)
            self.assertEqual(result['p99_ms'],99)
            self.assertEqual(result['errors'],1)
            self.assertEqual(result['error_pct'],1)
            self.assertEqual(result['window_s'],99.1)
            self.assertEqual(result['throughput_samples_s'],round(100/99.1,4))

    def test_empty_target_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'empty.jtl'
            path.write_text('label,timeStamp,elapsed,success\nPRECHECK_JDBC,0,1,true\n',encoding='utf-8')
            with self.assertRaises(ValueError):summarize(path)

if __name__ == '__main__':unittest.main()
