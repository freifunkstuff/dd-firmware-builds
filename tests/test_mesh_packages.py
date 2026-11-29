"""Exercise the mesh-only FFDD provider override and early build guard."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from prepare import prepare_mesh_packages


class MeshPackagesTests(unittest.TestCase):
    def test_ffdd_dependency_override_and_resolved_config_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            recipe = root / 'fw-feeds/pool/ddmesh-base/Makefile'
            recipe.parent.mkdir(parents=True)
            recipe.write_text('DEPENDS:= +@PACKAGE_wpa-cli +wpad-basic-mbedtls\n')
            builder = root / 'build.sh'
            builder.write_text('clean_up_exit() { exit "$1"; }\n'
                               'make() { return 0; }\n\tmake defconfig\n'
                               'echo compile-would-start\n')
            prepare_mesh_packages(root)
            self.assertEqual(recipe.read_text(), 'DEPENDS:= +@PACKAGE_wpa-cli +wpad-mesh-mbedtls\n')
            mesh = 'CONFIG_PACKAGE_wpad-mesh-mbedtls=y\n'
            basic = 'CONFIG_PACKAGE_wpad-basic-mbedtls=y\n'
            for config, expected in [(mesh, 0), (mesh + basic, 1), (basic, 1), ('', 1)]:
                with self.subTest(config=config):
                    (root / '.config').write_text(config)
                    result = subprocess.run(['bash', str(builder)], cwd=root, text=True,
                                            capture_output=True)
                    self.assertEqual(result.returncode, expected)
                    self.assertEqual('compile-would-start' in result.stdout, expected == 0)
