"""Verify that the CPE's legacy HT20 fallback preserves an explicit mesh HT40."""
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from prepare import cpe_wifi_width_hook


class MeshWidthHookTests(unittest.TestCase):
    def test_validated_mesh_width_is_not_overwritten(self):
        for capable, enabled, mode, writes in [
            (True, '1', 'HT40+', False), (True, '1', 'HT40-', False),
            (True, '1', 'HT20', True), (True, '1', 'VHT80', True),
            (True, '0', 'HT40+', True), (False, '1', 'HT40+', True),
        ]:
            with self.subTest(capable=capable, enabled=enabled, mode=mode):
                mock = '''flag=$1; width=$2
uci() {
    case "$*" in
        '-q get wireless.radio5g') return 0 ;;
        '-q get wireless.radio5g.ffdd_mesh_dfs_fixed') echo "$flag" ;;
        '-q get wireless.radio5g.htmode') echo "$width" ;;
        'set wireless.radio5g.htmode=HT20') echo 'set HT20' ;;
        *) return 1 ;;
    esac
}
'''
                run = subprocess.run(['sh', '-c', mock + cpe_wifi_width_hook(capable),
                                      'mock', enabled, mode], check=True, capture_output=True, text=True)
                self.assertEqual(run.stdout, 'set HT20\n' if writes else '')
