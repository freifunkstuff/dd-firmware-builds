import subprocess
import unittest
from pathlib import Path


PATCH = Path(__file__).resolve().parents[1] / 'patches/ffdd/wifi5g-ack-distance.patch'
SETUP, CGI = PATCH.read_text().split('--- a/www/admin/wifi-5g.cgi', 1)
CGI_ADDED = '\n'.join(line[1:] for line in CGI.splitlines() if line.startswith('+')
                      and not line.startswith('+++'))


def shell(script, *args):
    return subprocess.run(['sh', '-ec', script, 'test', *args], text=True, capture_output=True)


class Wifi5gAckDistanceTest(unittest.TestCase):
    def test_post_validation(self):
        validator = CGI_ADDED.split('\nack_distance=$(uci', 1)[0]
        for query, expected in (
            ('form_wifi_submit=1', ''),
            ('form_wifi_ack_distance=', '0'),
            ('form_wifi_ack_distance=0', '0'),
            ('form_wifi_ack_distance=3000', '3000'),
            ('form_wifi_ack_distance=003000', '3000'),
            ('form_wifi_ack_distance=114750', '114750'),
            ('form_wifi_ack_distance=114751', None),
            ('form_wifi_ack_distance=-1', None),
            ('form_wifi_ack_distance=3.5', None),
            ('form_wifi_ack_distance=3e3', None),
            ('form_wifi_ack_distance=%2B3000', None),
            ('form_wifi_ack_distance=3000%22', None),
            ('form_wifi_ack_distance', None),
            ('form_wifi_ack_distance=1&form_wifi_ack_distance=2', None),
        ):
            with self.subTest(query=query):
                result = shell(validator + '\nQUERY_STRING=$1\nvalidate_ack_distance_post\n'
                               'printf "%s" "$ack_distance_setting"\n', query)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected)
        self.assertLess(CGI.index('elif ! validate_ack_distance_post'),
                        CGI.index('uci set wireless.radio5g.distance='))

    def test_existing_value_and_default_render(self):
        lines = CGI_ADDED.splitlines()
        read_saved = '\n'.join(line for line in lines if line.startswith(('ack_distance=$(',
                                                                          'case "$ack_distance"')))
        field = next(line for line in lines if 'name="form_wifi_ack_distance"' in line)
        for saved, expected in [('3000', '3000'), ('', '0'), ('"><script>', '0')]:
            with self.subTest(saved=saved):
                result = shell('uci() { printf "%s" "$saved"; }\nsaved=$1\n' + read_saved +
                               '\ncat <<EOF\n' + field + '\nEOF\n', saved)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f'value="{expected}"', result.stdout)

    def test_rebuild_restores_existing_value_including_zero(self):
        snapshot = next(line[1:] for line in SETUP.splitlines() if 'ack_distance_5g="$(' in line)
        restore = next(line[1:] for line in SETUP.splitlines() if 'uci set wireless.radio5g.distance=' in line)
        self.assertLess(SETUP.index(snapshot), SETUP.index('rm -f /etc/config/wireless'))
        self.assertLess(SETUP.index('uci set wireless.radio5g.type='), SETUP.index(restore))
        for saved in ('3000', '0', ''):
            with self.subTest(saved=saved):
                result = shell('''
uci() {
    case "$*" in
        '-q get wireless.radio5g.distance') printf '%s' "$saved";;
        'set wireless.radio5g.distance='*) printf '%s' "${2#*=}";;
        *) return 1;;
    esac
}
saved=$1
''' + snapshot + '\nsaved=\n' + restore + '\n', saved)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, saved)
