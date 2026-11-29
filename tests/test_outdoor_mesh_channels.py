"""Exercise RC outdoor channel policy, wiphy filtering and durable boot eligibility."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / 'patches/ffdd/outdoor-mesh-v3.patch'


def extract(name):
    hunk = PATCH.read_text().split(f'+++ b/usr/lib/ddmesh/{name}\n', 1)[1]
    lines = hunk.split('\n--- ', 1)[0].splitlines()[1:]
    assert all(line.startswith('+') for line in lines)
    return '\n'.join(line[1:] for line in lines) + '\n'


def database(*rules):
    header = struct.pack('>4sI2sHI', b'RGDB', 20, b'DE', 4, 0)
    start = (20 + 2 * len(rules) + 3) & ~3
    pointers = b''.join(struct.pack('>H', (start + i * 16) // 4) for i in range(len(rules)))
    table = (header + struct.pack('>BBBx', 3, len(rules), 1) + pointers).ljust(start, b'\0')
    return table + b''.join(struct.pack('>BBHIII', 16, flags, 2500, lo * 1000, hi * 1000, bw * 1000)
                            for lo, hi, bw, flags in rules)


def frequency(channel, **flags):
    return {'freq': 5000 + 5 * channel, **flags}


DEFAULT_DB = database((5150, 5350, 80, 2), (5470, 5725, 160, 4), (5725, 5875, 80, 0))


class OutdoorMeshChannelsTests(unittest.TestCase):
    def run_channels(self, width, freqs, *, mode='active', country='DE', current='DE',
                     private='00', ht_capa=2, db=DEFAULT_DB):
        ucode = os.environ.get('UCODE') or shutil.which('ucode')
        if not ucode:
            self.skipTest('native ucode unavailable')
        # ucode merges the kernel's split replies into one object for a scoped dump.
        fixture = {'wiphy': 0, 'wiphy_bands': [None, {'ht_capa': ht_capa, 'freqs': freqs}]}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            program = path / 'regdb.uc'
            source = extract('ddmesh-outdoor-regdb.uc')
            source = source.replace("'/lib/firmware/regulatory.db'", json.dumps(str(path / 'regulatory.db')))
            source = source.replace("import * as nl from 'nl80211';", f'''
const nl = {{
    const: {{ NL80211_CMD_GET_REG: 1, NL80211_CMD_GET_WIPHY: 2, NLM_F_DUMP: 3 }},
    request: (cmd, flags, attrs) => cmd == 1 ?
        {{ reg_alpha2: attrs ? {json.dumps(private)} : {json.dumps(current)} }} : {json.dumps(fixture)}
}};''')
            program.write_text(source)
            (path / 'regulatory.db').write_bytes(db)
            flags = ['-L', os.environ['UCODE_MODULES']] if os.environ.get('UCODE_MODULES') else []
            return subprocess.run([ucode, *flags, str(program), country, str(width), 'phy0', mode],
                                  capture_output=True, text=True)

    def test_outdoor_pairs_nop_and_non_dfs(self):
        fixture = [frequency(36), frequency(116, radar=True, dfs_state=1),
                   frequency(120, radar=True), frequency(124, radar=True),
                   frequency(128, disabled=True), frequency(132, no_ir=True),
                   frequency(140), frequency(144, indoor_only=True),
                   frequency(149), frequency(153)]
        r = self.run_channels(40, fixture)
        self.assertEqual((r.returncode, r.stdout.splitlines()), (0, [
            '116 120 HT40+', '120 116 HT40-', '149 153 HT40+', '153 149 HT40-']), r.stderr)
        r = self.run_channels(20, fixture)
        self.assertEqual((r.returncode, r.stdout.splitlines()), (0, ['116', '120', '124', '140', '149', '153']), r.stderr)

    def test_active_direction_and_indoor_secondary(self):
        f = [frequency(116, no_ht40_plus=True), frequency(120)]
        self.assertEqual(self.run_channels(40, f).stdout.splitlines(), ['120 116 HT40-'])
        self.assertEqual(self.run_channels(40, [f[0], frequency(120, indoor_only=True)]).stdout, '')
        self.assertEqual(self.run_channels(40, f, ht_capa=0).stdout, '')

    def test_pending_and_saved_use_hardware_not_old_regulatory_flags(self):
        f = [frequency(36), frequency(116, disabled=True, no_ht40_plus=True),
             frequency(120, no_20mhz=True, no_ir=True), frequency(149)]
        pairs = ['116 120 HT40+', '120 116 HT40-']
        self.assertEqual(self.run_channels(40, f, current='00').stdout.splitlines(), pairs)
        self.assertEqual(self.run_channels(40, f, mode='saved').stdout.splitlines(), pairs)
        self.assertEqual(self.run_channels(40, f, current='00', private='DE').stdout, '')
        self.assertEqual(self.run_channels(20, f, mode='status', current='00').stdout, 'pending\n')
        self.assertEqual(self.run_channels(20, f, mode='status', current='00', private='DE').stdout, 'applied\n')

    def test_adjacent_geometry_auto_bandwidth_and_bounds(self):
        f = [frequency(140), frequency(144), frequency(149), frequency(153)]
        db = database((5470, 5725, 160, 4), (5725, 5735, 10, 16),
                      (5735, 5755, 20, 16), (5755, 5775, 20, 16))
        self.assertEqual(self.run_channels(40, f, db=db).stdout.splitlines(), [
            '149 153 HT40+', '153 149 HT40-'])
        r = self.run_channels(40, f)
        self.assertIn('140 144 HT40+', r.stdout)
        for invalid in (b'RGDB', DEFAULT_DB[:22], DEFAULT_DB[:24] + b'\xff\xff'):
            r = self.run_channels(20, f, db=invalid)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(r.stdout, '')
        r = self.run_channels(20, f, country='US')
        self.assertNotEqual(r.returncode, 0)

    def test_shell_accepts_canonical_dynamic_channels_only(self):
        source = '''uci() { printf '%s\\n' JP; }
ucode() { [ "$2 $3 $4 $5" = 'JP 40 phy0 saved' ] || return 1; printf '149 153 HT40+\\n'; }
''' + extract('ddmesh-outdoor-mesh.sh')
        for value, good in (('149', True), ('149.0', False), ('0149', False), ('147', False)):
            r = subprocess.run(['sh', '-c', source + f'ddmesh_outdoor_mesh_htmode phy0 {value} 40 saved'],
                               capture_output=True, text=True)
            self.assertEqual((r.returncode == 0, r.stdout), (good, 'HT40+\n' if good else ''))
