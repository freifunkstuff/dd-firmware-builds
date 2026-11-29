"""Exercise the actual preinit ART selector with a mocked module loader."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / 'patches/cpe510/902-cpe510-art-profile.patch'


class ArtSwitchTests(unittest.TestCase):
    def test_existing_profile_selects_slot_with_standard_default(self):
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
                ('standard', 'tplink,cpe510-v3', '0', False),
                ('unknown', 'tplink,cpe510-v3', '0', False),
                ('high-power', 'tplink,cpe510-v1', '0', True),
                ('high-power', 'tplink,cpe510-v2', '0', True),
                ('high-power', 'tplink,cpe510-v3', '0', True),
                ('high-power', 'unrelated,board', '0', False),
                ('high-power', 'tplink,cpe510-v3', '1', False),
            ]:
                with self.subTest(value=value, board=board, initramfs=initramfs):
                    setup = '''board_name() { printf '%s\\n' "$BOARD"; }
uci() {
    if [ "$3" = ddmesh.network.wifi5g_art_profile ]; then printf '%s\\n' "$ART_PROFILE"; return; fi
    if [ "$3" = ddmesh.network.wifi5g_art_alternate ]; then echo 1; return; fi
    return 1
}
boot_hook_add() { "$2"; }
'''
                    command = 'ART_PROFILE=$1; BOARD=$2; INITRAMFS=$3\n' + setup + hook + '\nexit 0'
                    r = subprocess.run(['sh', '-c', command, 'mock', value, board, initramfs],
                                       text=True, capture_output=True, check=True)
                    expected = 'ath9k dd_art_profile=high-power\n' if should_load else ''
                    self.assertEqual(r.stdout, expected)
