"""Exercise the actual preinit ART selector with a mocked module loader."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / 'patches/cpe510/902-cpe510-art-profile.patch'


class ArtSwitchTests(unittest.TestCase):
    def test_only_new_explicit_cli_flag_selects_alternate(self):
        hook = PATCH.read_text().split('+++ b/package/base-files/files/lib/preinit/81_cpe510_art_profile\n', 1)[1]
        hook = hook.split('\ndiff --git ', 1)[0].splitlines()[1:]
        self.assertTrue(all(line.startswith('+') for line in hook))
        hook = '\n'.join(line[1:] for line in hook) + '\n'
        with tempfile.TemporaryDirectory() as work:
            tests = Path(work)
            (tests / 'caps').write_text('wifi5g_art_profile=1\n')
            (tests / 'loader').write_text('#!/bin/sh\ncat "$1/90-ath9k"\n')
            (tests / 'loader').chmod(0o755)
            hook = hook.replace('/rom/etc/ddmesh/device-capabilities', str(tests / 'caps'))
            hook = hook.replace('/sys/module/ath9k', str(tests / 'loaded'))
            hook = hook.replace('/sbin/kmodloader', str(tests / 'loader'))
            for value, board, initramfs, should_load in [
                ('', 'tplink,cpe510-v3', '0', False),
                ('0', 'tplink,cpe510-v3', '0', False),
                ('high-power', 'tplink,cpe510-v3', '0', False),
                ('1', 'tplink,cpe510-v1', '0', True),
                ('1', 'tplink,cpe510-v2', '0', True),
                ('1', 'tplink,cpe510-v3', '0', True),
                ('1', 'unrelated,board', '0', False),
                ('1', 'tplink,cpe510-v3', '1', False),
            ]:
                with self.subTest(value=value, board=board, initramfs=initramfs):
                    setup = '''board_name() { printf '%s\\n' "$BOARD"; }
uci() {
    if [ "$3" = ddmesh.network.wifi5g_art_profile ]; then echo high-power; return; fi
    if [ "$3" = ddmesh.network.wifi5g_art_alternate ]; then printf '%s\\n' "$CLI_VALUE"; return; fi
    return 1
}
boot_hook_add() { "$2"; }
'''
                    command = 'CLI_VALUE=$1; BOARD=$2; INITRAMFS=$3\n' + setup + hook + '\nexit 0'
                    r = subprocess.run(['sh', '-c', command, 'mock', value, board, initramfs],
                                       text=True, capture_output=True, check=True)
                    expected = 'ath9k dd_art_profile=high-power\n' if should_load else ''
                    self.assertEqual(r.stdout, expected)
