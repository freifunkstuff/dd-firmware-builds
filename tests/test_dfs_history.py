"""Exercise the actual collector parser from the FFDD overlay patch."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

PATCH = Path(__file__).resolve().parents[1] / 'patches/ffdd/dfs-history.patch'
MESH = 'mesh5g-80211s'


def log(message, epoch=1770000000, tag='wpa_supplicant[123]', facility='daemon.notice'):
    return f'Mon Feb  2 02:40:00 2026 [{epoch}.123] {facility} {tag}: {message}\n'


class DfsHistoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', str(PATCH)],
                       cwd=self.root, check=True, capture_output=True)
        self.spool = self.root / "collector's work"
        self.spool.mkdir()
        self.clock = self.root / 'uptime'
        self.set_clock(12)
        self.base = self.root / 'ffdd-dfs-history'
        busybox = shutil.which('busybox')
        self.command = ([busybox, 'awk'] if busybox else ['awk']) + [
            '-v', f'base={self.base}', '-v', f'work={self.spool}', '-v', f'clock={self.clock}',
            '-f', str(self.root / 'usr/lib/ddmesh/ffdd-dfs-history.awk'),
        ]

    def set_clock(self, uptime):
        self.clock.write_text(f'{uptime}.00 0.00\n')

    def history(self):
        return self.base.with_suffix('.tsv').read_text().splitlines()

    def test_scoped_events_and_format(self):
        lines = [
            log(f'{MESH}: DFS-CAC-START freq=5500 chan=100 sec_chan=-1, width=0, cac_time=60s'),
            log(f'{MESH}: DFS-CAC-COMPLETED success=1 freq=5500 ht_enabled=1 chan_width=2 radar_detected=0'),
            log(f'{MESH}: DFS-CAC-COMPLETED success=0 freq=5500 radar_detected=1'),
            log('wifi5ap: DFS-RADAR-DETECTED freq=5500 chan_width=2', tag='hostapd'),
            log(f'{MESH}: DFS-NOP-FINISHED freq=5500'),
            log(f'{MESH}: DFS-NEW-CHANNEL freq=5560'),
            log(f'{MESH}: MESH-PEER-CONNECTED 11:22:33:44:55:66'),
            log(f'{MESH}: MESH-PEER-DISCONNECTED 11:22:33:44:55:66'),
            log('restart wifi', tag='ddmesh-boot', facility='user.notice'),
            log('mesh2g-80211s: MESH-PEER-CONNECTED 11:22:33:44:55:66'),
            log('wifi2ap: DFS-RADAR-DETECTED freq=2462'),
            log('wifi6ap: DFS-RADAR-DETECTED freq=6050'),
            log('wifi5ap: DFS-NOP-FINISHED'),
            log(f'{MESH}: DFS-CAC-COMPLETED success=1 freq=5500', tag='random'),
            log(f'{MESH}: prefix DFS-RADAR-DETECTED freq=5500'),
            log('restart wifi later', tag='ddmesh-boot'),
        ]
        subprocess.run(self.command, text=True, input=''.join(lines), check=True)
        self.assertEqual(self.history(), [f'1770000000\t{row}' for row in [
            f'cac_start\t{MESH}\t5500\twidth_mhz=40',
            f'cac_complete\t{MESH}\t5500\tchan_width=2 success=1 radar_detected=0',
            f'cac_complete\t{MESH}\t5500\tsuccess=0 radar_detected=1',
            'radar\twifi5ap\t5500\tchan_width=2', f'nop_finished\t{MESH}\t5500\t-',
            f'new_channel\t{MESH}\t5560\t-', f'mesh_connected\t{MESH}\t-\t-',
            f'mesh_disconnected\t{MESH}\t-\t-', 'wifi_restart\t-\t-\t-',
        ]])
        self.assertGreater(int(self.base.with_suffix('.since').read_text()), 0)
        self.assertFalse(any(self.spool.iterdir()))

    def test_ring_limit_and_order_even_when_wall_clock_moves_back(self):
        lines = [log(f'{MESH}: DFS-RADAR-DETECTED freq=5500', 1770000300 - i)
                 for i in range(300)]
        subprocess.run(self.command, text=True, input=''.join(lines), check=True)
        history = self.history()
        self.assertEqual(len(history), 256)
        self.assertEqual([int(row.split('\t', 1)[0]) for row in history],
                         list(range(1770000256, 1770000000, -1)))

    def test_expiry_runs_on_tick_without_new_events(self):
        import time

        def await_state(expected_count):
            for _ in range(200):
                try:
                    if len(self.history()) == expected_count:
                        return
                except FileNotFoundError:
                    pass
                time.sleep(0.01)
            self.fail(f'History did not reach {expected_count} rows')

        with subprocess.Popen(self.command, stdin=subprocess.PIPE, text=True) as process:
            try:
                process.stdin.write(log(f'{MESH}: DFS-NOP-FINISHED freq=5500'))
                process.stdin.flush()
                await_state(1)
                self.set_clock(12 + 30 * 24 * 60 * 60)
                process.stdin.write('!ffdd-tick\n')
                process.stdin.flush()
                await_state(0)
            finally:
                process.stdin.close()
                self.assertEqual(process.wait(timeout=5), 0)


if __name__ == '__main__':
    unittest.main()
