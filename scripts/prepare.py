#!/usr/bin/env python3
"""Add one experimental device to a CLEAN checkout of a PINNED FFDD release.

Only the temporary checkout is modified. The official repository, base target,
other devices and this repository's vendor patch files are not modified.
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]


def uncomment_hash_json(text: str) -> dict:
    lines = []
    for line in text.splitlines():
        in_string = escaped = False
        for index, char in enumerate(line):
            if char == '"' and not escaped:
                in_string = not in_string
            if char == '#' and not in_string:
                line = line[:index]
                break
            escaped = char == '\\' and not escaped
        lines.append(line)
    return json.loads('\n'.join(lines))


def check_git(checkout: Path, lock: dict) -> None:
    head = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip()
    tag = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', f"refs/tags/{lock['tag']}"], text=True).strip()
    if head != lock['commit_sha'] or tag != lock['tag_object_sha']:
        raise ValueError(f'FFDD checkout does not match reviewed {lock["tag"]} commit/tag SHA')
    if subprocess.check_output(['git', '-C', str(checkout), 'status', '--porcelain'], text=True).strip():
        raise ValueError('FFDD checkout is not clean; prepare a fresh release clone')


def device_paths(device: dict, root: Path) -> None:
    ident = device['id']
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,60}', ident):
        raise ValueError(f'invalid device ID: {ident!r}')
    if not re.fullmatch(r'[a-z0-9_.-]+', device['dd_target']):
        raise ValueError('invalid DD build target')
    for key in ('openwrt_device', 'openwrt_platform'):
        if not re.fullmatch(r'[a-z0-9_-]+', device[key]):
            raise ValueError(f'invalid {key}')
    if not isinstance(device['revision'], int) or isinstance(device['revision'], bool) or device['revision'] < 1:
        raise ValueError('device revision must be a positive integer')
    if device.get('patches'):
        patches = (root / device['patches']).resolve()
        if not patches.is_relative_to(root.resolve()) or not patches.is_dir():
            raise ValueError('device patch directory must be within this repository')


def prepare_mesh_packages(checkout: Path) -> None:
    # FFDD's ddmesh-wifi selects this concrete provider (not a virtual
    # dependency), even when OpenWrt's target defaults select mesh WPAD.
    recipe_path = checkout / 'fw-feeds/pool/ddmesh-base/Makefile'
    recipe = recipe_path.read_text()
    old = '+@PACKAGE_wpa-cli +wpad-basic-mbedtls\n'
    if recipe.count(old) != 1:
        raise ValueError('FFDD ddmesh-wifi dependency changed; review the WPAD provider')
    recipe_path.write_text(recipe.replace(old, '+@PACKAGE_wpa-cli +wpad-mesh-mbedtls\n'))

    builder = checkout / 'build.sh'
    script = builder.read_text()
    marker = '\tmake defconfig\n'
    if script.count(marker) != 1:
        raise ValueError('FFDD defconfig hook changed; review the WPAD preflight')
    preflight = '''\tmake defconfig || clean_up_exit 1
\tif [ "$(grep -E '^CONFIG_PACKAGE_wpad(-[a-z0-9-]+)?=y$' .config)" != 'CONFIG_PACKAGE_wpad-mesh-mbedtls=y' ]; then
\t\techo 'Mesh WPAD preflight failed: expected only wpad-mesh-mbedtls built into rootfs' >&2
\t\tgrep -E '^CONFIG_PACKAGE_wpad.*=[ym]$' .config >&2 || true
\t\tclean_up_exit 1
\tfi
\techo 'Mesh WPAD preflight passed: wpad-mesh-mbedtls is the rootfs provider'
'''
    builder.write_text(script.replace(marker, preflight))
    subprocess.run(['bash', '-n', str(builder)], check=True)


def cpe_wifi_width_hook(outdoor_mesh: bool) -> str:
    preserve_mesh_width = '''    if [ "$(uci -q get wireless.radio5g.ffdd_mesh_dfs_fixed)" = 1 ]; then
        case "$(uci -q get wireless.radio5g.htmode)" in
            HT40+|HT40-) exit 0 ;;
        esac
    fi
''' if outdoor_mesh else ''
    return ('if uci -q get wireless.radio5g >/dev/null; then\n'
            + preserve_mesh_width
            + '    uci set wireless.radio5g.htmode=HT20\nfi\n')


def prepare(root: Path, checkout: Path, lock: dict, device: dict) -> str:
    device_paths(device, root)
    check_git(checkout, lock)
    data = uncomment_hash_json((checkout / 'build.json').read_text())
    targets = data['targets']
    base_index, base = next(((i, entry) for i, entry in enumerate(targets)
                             if entry.get('name') == device['dd_target']), (None, None))
    if base is None:
        raise ValueError(f"no FFDD target {device['dd_target']}")
    template = next((item for item in targets if item.get('type') == 'template'
                     and item.get('name') == base['template']), None)
    if template is None:
        raise ValueError('missing FFDD template for selected target')
    cfg = {**template, **base}
    if cfg['openwrt_rev'] != device['expected_openwrt_rev']:
        raise ValueError(f"FFDD {lock['tag']} changed OpenWrt from {device['expected_openwrt_rev']}; review backports")
    for selector in ('selector-patches', 'selector-config', 'selector-files', 'selector-feeds'):
        if cfg[selector] != device['expected_selector']:
            raise ValueError(f'FFDD {selector} changed to {cfg[selector]}; review target configuration')
    target = f"{base['name']}.{device['id']}"
    if any(item.get('name') == target for item in targets):
        raise ValueError(f'target {target} already exists')

    selector = cfg['selector-config']
    original_cfg = checkout / 'fw-configs' / selector / base['config']
    source = original_cfg.read_text()
    pattern = re.compile(r'^(CONFIG_TARGET_DEVICE_[a-z0-9_-]+_DEVICE_[a-z0-9_-]+)=y$', re.M)
    existing = pattern.findall(source)
    if not existing or 'CONFIG_TARGET_PER_DEVICE_ROOTFS=y' not in source:
        raise ValueError('missing FFDD per-device rootfs/selected device profiles')
    source = pattern.sub(lambda match: f'# {match.group(1)} is not set', source)
    symbol = f"CONFIG_TARGET_DEVICE_{device['openwrt_platform']}_DEVICE_{device['openwrt_device']}"
    if re.search(rf'^(# )?{re.escape(symbol)}\b', source, re.M):
        source = re.sub(rf'^# {re.escape(symbol)} is not set$', f'{symbol}=y', source, flags=re.M)
        if f'{symbol}=y' not in source:
            raise ValueError(f'could not enable OpenWrt device {symbol}')
    else:
        source += f'\n{symbol}=y\n'
    package_symbol = symbol.replace('CONFIG_TARGET_DEVICE_', 'CONFIG_TARGET_DEVICE_PACKAGES_', 1)
    if package_symbol not in source:
        source += f'{package_symbol}=""\n'
    if device['rootfs'] == 'squashfs':
        if 'CONFIG_TARGET_ROOTFS_SQUASHFS=y' not in source:
            raise ValueError('DD release does not enable squashfs')
        for key in ('CONFIG_TARGET_ROOTFS_INITRAMFS', 'CONFIG_TARGET_INITRAMFS_FORCE',
                    'CONFIG_TARGET_INITRAMFS_COMPRESSION_NONE'):
            source = source.replace(f'{key}=y', f'# {key} is not set')
    else:
        raise ValueError(f'unsupported filesystem: {device["rootfs"]}')
    if len(re.findall(r'^CONFIG_TARGET_DEVICE_[a-z0-9_-]+_DEVICE_[a-z0-9_-]+=y$', source, re.M)) != 1:
        raise ValueError('device isolation failed; more than one device selected')
    # Small devices can omit unused peripherals and diagnostics. OpenWrt still
    # resolves dependencies of the packages that remain selected.
    outdoor_mesh = device.get('experimental_outdoor_mesh') is True
    if outdoor_mesh:
        if device['id'] not in ('cpe510-v1', 'cpe510-v2', 'cpe510-v3'):
            raise ValueError('CPE510 outdoor mesh overlay requires a CPE510 device profile')
        for old, new in (
            ('CONFIG_PACKAGE_wpad-basic-mbedtls=y', '# CONFIG_PACKAGE_wpad-basic-mbedtls is not set'),
            ('# CONFIG_PACKAGE_wpad-mesh-mbedtls is not set', 'CONFIG_PACKAGE_wpad-mesh-mbedtls=y'),
        ):
            if source.count('\n' + old + '\n') != 1:
                raise ValueError(f'review package selection: {old}')
            source = source.replace('\n' + old + '\n', '\n' + new + '\n')
        prepare_mesh_packages(checkout)
    omitted = device.get('omit_packages', [])
    for package in omitted:
        if not re.fullmatch(r'[a-z0-9][a-z0-9_.+-]*', package):
            raise ValueError(f'invalid omitted package: {package!r}')
        key = f'CONFIG_PACKAGE_{package}'
        source = re.sub(rf'^(?:{re.escape(key)}=[ym]|# {re.escape(key)} is not set)\n', '', source, flags=re.M)
        source += f'\n# {key} is not set\n'
    # OpenWrt groups compile dependencies by Makefile, including dependencies
    # of its unselected sibling packages. Suppress unused USB metapackages in
    # this disposable checkout so ddmesh-base does not compile their libraries.
    usb_meta = set(omitted) & {'ddmesh-tethering', 'ddmesh-usb-console', 'ddmesh-usb-storage'}
    if usb_meta:
        makefile = checkout / 'fw-feeds' / 'pool' / 'ddmesh-base' / 'Makefile'
        recipe = makefile.read_text()
        for package in sorted(usb_meta):
            definition = f'$(eval $(call BuildPackage,$(PKG_NAME)-{package.removeprefix("ddmesh-")}))\n'
            if recipe.count(definition) != 1:
                raise ValueError(f'FFDD build recipe for {package} changed; review')
            recipe = recipe.replace(definition, '')
        makefile.write_text(recipe)
    cfg_name = original_cfg.name.removesuffix('.cfg') + f".{device['id']}.cfg"
    (original_cfg.parent / cfg_name).write_text(source)

    patch_selector = f"{cfg['selector-patches']}-{device['id']}"
    patch_dir = checkout / 'fw-patches' / patch_selector
    patch_dir.mkdir()
    base_patches = sorted((checkout / 'fw-patches' / cfg['selector-patches']).glob('*.patch'))
    extra_patches = sorted((root / device['patches']).glob('*.patch')) if device.get('patches') else []
    if outdoor_mesh:
        backend = root / 'patches/cpe510-v3-dfs/903-ucode-mesh-dfs-fixed-channel.patch'
        if not backend.is_file():
            raise ValueError('missing experimental outdoor mesh backend')
        package_defaults = backend.with_name('904-wpad-mesh-target-default.patch')
        if not package_defaults.is_file():
            raise ValueError('missing mesh wpad default-package override')
        mesh_peering = backend.with_name('905-wpad-mesh-on-channel-action.patch')
        if not mesh_peering.is_file():
            raise ValueError('missing on-channel mesh peering fix')
        shared_ap = backend.with_name('906-wifi-shared-mesh-ap.patch')
        if not shared_ap.is_file():
            raise ValueError('missing shared-radio mesh and AP integration')
        non_dfs = backend.with_name('907-wifi-fixed-outdoor-nondfs.patch')
        if not non_dfs.is_file():
            raise ValueError('missing fixed outdoor non-DFS support')
        extra_patches.extend([backend, package_defaults, mesh_peering, shared_ap, non_dfs])
    if not base_patches or (device.get('patches') and not extra_patches):
        raise ValueError('missing DD base or requested device patches')
    names = [p.name for p in base_patches + extra_patches]
    if names != sorted(names) or len(set(names)) != len(names):
        raise ValueError('device patches must follow DD patch order without collisions')
    for patch in base_patches + extra_patches:
        shutil.copy2(patch, patch_dir / patch.name)

    files_selector = f"{cfg['selector-files']}-{device['id']}"
    files_path = checkout / 'fw-files'
    shared = files_path / (files_selector + '.common')
    shared.symlink_to(cfg['selector-files'] + '.common', target_is_directory=True)
    specific = files_path / files_selector
    shutil.copytree(files_path / cfg['selector-files'], specific, symlinks=True)
    if device.get('ht20_only_5ghz'):
        # The standard FFDD generator requests an 80 MHz mode, which does
        # not exist on single-band 802.11n CPEs.
        hook = specific / 'etc' / 'ddmesh' / 'post-setup-wifi.sh'
        if hook.exists() or hook.is_symlink():
            raise ValueError('device overlay already has a post-setup-wifi hook')
        hook.parent.mkdir(parents=True, exist_ok=True)
        base_hook = files_path / (cfg['selector-files'] + '.common') / 'etc' / 'ddmesh' / hook.name
        hook.write_text(base_hook.read_text().rstrip() + '\n\n' + cpe_wifi_width_hook(outdoor_mesh))
        hook.chmod(0o755)
    if device.get('switchable_art_calibration') is True:
        if device['id'] not in ('cpe510-v1', 'cpe510-v2', 'cpe510-v3'):
            raise ValueError('switchable ART calibration is only reviewed for CPE510 builds')
        if device['calibration_offset'] != 0x1000:
            raise ValueError('switchable CPE510 builds must default to ART 0x1000')
        capabilities = specific / 'etc' / 'ddmesh' / 'device-capabilities'
        capabilities.parent.mkdir(parents=True, exist_ok=True)
        capabilities.write_text('wifi5g_art_profile=1\nwifi5g_art_default=standard\n')
        wifi_cgi = specific / 'www' / 'admin' / 'wifi-5g.cgi'
        if not wifi_cgi.exists():
            wifi_cgi.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(shared / 'www' / 'admin' / wifi_cgi.name, wifi_cgi)
        subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i',
                        str(root / 'patches/ffdd/wifi5g-art-profile.patch')], cwd=specific, check=True,
                       stdout=sys.stderr)
        subprocess.run(['sh', '-n', str(wifi_cgi)], check=True)
    if outdoor_mesh:
        overlay = root / 'patches/ffdd/outdoor-mesh-v3.patch'
        # This overlay is based on the pinned FFDD files with the ART UI already applied.
        for name in ('usr/lib/ddmesh/ddmesh-setup-wifi.sh',):
            target_file = specific / name
            if not target_file.exists():
                target_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(shared / name, target_file)
        power_ui = overlay.with_name('outdoor-mesh-power-ui.patch')
        for addition in (overlay, power_ui, overlay.with_name('wifi5g-ack-distance.patch'),
                          overlay.with_name('dfs-history.patch'),
                         overlay.with_name('dfs-history-view.patch')):
            subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i',
                            str(addition)], cwd=specific, check=True, stdout=sys.stderr)
        init = specific / 'etc/init.d/ffdd-dfs-history'
        init.chmod(0o755)
        autostart = specific / 'etc/rc.d/S95ffdd-dfs-history'
        autostart.parent.mkdir(parents=True, exist_ok=True)
        autostart.symlink_to('../init.d/ffdd-dfs-history')
        with (specific / 'etc/ddmesh/device-capabilities').open('a') as marker_file:
            marker_file.write('wifi5g_outdoor_mesh=1\n')
        for name in ('www/admin/wifi-5g.cgi', 'usr/lib/ddmesh/ddmesh-setup-wifi.sh',
                     'usr/lib/ddmesh/ddmesh-outdoor-mesh.sh'):
            subprocess.run(['sh', '-n', str(specific / name)], check=True)
    release = (specific / 'etc' / 'version').read_text().strip()
    if release != lock['version']:
        raise ValueError(f'FFDD /etc/version={release} differs from reviewed {lock["version"]}')
    # Preserve FFDD's NUMERIC /etc/version: its autoupdater compares integer parts.
    marker = specific / 'etc' / 'dd-device-build'
    marker.write_text(f'ffdd_version={release}\ndevice={device["id"]}\n'
                      f'device_revision=r{device["revision"]}\n'
                      f'display_version={release}-{device["id"]}-r{device["revision"]}\n'
                      f'ffdd_commit={lock["commit_sha"]}\n')

    new_target = {
        'template': base['template'], 'name': target, 'config': cfg_name,
        'openwrt_variant': device['id'], 'selector-patches': patch_selector,
        'selector-files': files_selector, 'disabled': False,
    }
    targets.insert(base_index + 1, new_target)
    (checkout / 'build.json').write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n')
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='clean official FFDD tag checkout')
    parser.add_argument('--device', required=True, help='devices/<id>.json')
    args = parser.parse_args()
    root = REPO.resolve()
    lock = json.loads((root / 'upstream.json').read_text())
    device = json.loads((root / 'devices' / (args.device + '.json')).read_text())
    print(prepare(root, args.source.resolve(), lock, device))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'PREPARE ERROR: {error}', file=sys.stderr)
        raise SystemExit(1)
