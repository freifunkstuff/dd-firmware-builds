import subprocess
import tempfile
import unittest
from pathlib import Path


PATCH = Path(__file__).resolve().parents[1] / 'patches/ffdd/dfs-history-view.patch'


class DfsHistoryViewTest(unittest.TestCase):
    def test_snapshot_is_escaped_and_newest_first(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            subprocess.run(['patch', '-s', '-p1', '-i', str(PATCH)], cwd=root, check=True)
            view = root / 'usr/lib/ddmesh/ffdd-dfs-history-view.sh'
            base = root / 'events'
            cmd = ['sh', str(view), str(base)]
            env = {'TZ': 'UTC', 'PATH': '/usr/bin:/bin'}
            empty = subprocess.check_output(cmd, env=env, text=True)
            self.assertIn('Keine Ereignisse', empty)
            base.with_suffix('.since').write_text('1760000000\n')
            base.with_suffix('.tsv').write_text(
                '1760000000\tcac_start\tmesh\t5540\twidth_mhz=40\n'
                '1760000001\tradar\t<script>\t5540\tA&B\n')
            output = subprocess.check_output(cmd, env=env, text=True)
            self.assertIn('Erfasst seit:', output)
            self.assertIn('&lt;script&gt;', output)
            self.assertIn('A&amp;B', output)
            self.assertNotIn('<script>', output)
            self.assertLess(output.index('Radar erkannt'), output.index('CAC gestartet'))


if __name__ == '__main__':
    unittest.main()
