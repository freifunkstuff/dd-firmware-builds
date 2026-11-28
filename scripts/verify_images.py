#!/usr/bin/env python3
"""Fail-closed OFFLINE checks for an experimental single-device FFDD build.

This program reads factory/sysupgrade files and unpacks them in a temporary
folder; it never uploads, boots, writes flash or proves physical bootability.
"""

import argparse
import fnmatch
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

REPO = Path(__file__).resolve().parents[1]
# CPE510 release profiles reviewed against OpenWrt v25.12.4 and its pinned
# firmware-utils c42a3bc53da869d02c8ae4d62b3b08a95ff5833f.
CPE510_PROFILES = {'cpe510-v1', 'cpe510-v2', 'cpe510-v3'}
CPE510_DEFAULT_OFFSET = 0x1000
ART_PROFILES = {0x1000: 'standard', 0x5000: 'high-power'}


def run(*argv: str) -> str:
    return subprocess.check_output(argv, text=True, stderr=subprocess.PIPE)


def parse_partitions(text: str, title: str) -> dict[str, tuple[int, int]]:
    if title not in text:
        raise ValueError(f'missing safeloader section: {title}')
    section = text.split(title, 1)[1].split('\n[', 1)[0]
    result = {}
    for line in section.splitlines():
        match = re.fullmatch(r'([a-fA-F0-9]{8})\s+([a-fA-F0-9]{8})\s+(\S+)', line.strip())
        if match:
            if match[3] in result:
                raise ValueError(f'duplicate safeloader partition: {match[3]}')
            result[match[3]] = (int(match[1], 16), int(match[2], 16))
    if not result:
        raise ValueError(f'no partitions parsed from safeloader section {title}')
    return result


def parse_build_marker(text: str) -> dict[str, str]:
    """A lab artifact's provenance must be unambiguous and COMPLETE."""
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition('=')
        if not sep or not re.fullmatch(r'[a-z_]+', key) or key in result:
            raise ValueError('invalid or duplicate /etc/dd-device-build key')
        result[key] = value
    expected_keys = {'ffdd_version', 'device', 'device_revision', 'display_version', 'ffdd_commit'}
    if set(result) != expected_keys:
        raise ValueError('missing or unexpected /etc/dd-device-build keys')
    return result


def check_embedded_credentials(text: str, expected_mesh: str, register_prefix: str) -> None:
    """Require exact, unique UCI values without logging either value."""
    if not expected_mesh or not register_prefix:
        raise ValueError('missing DD build parameters')
    mesh = re.findall(r"^\s*option\s+wifi_mesh_key\s+'([^']*)'\s*$", text, re.M)
    registration = re.findall(r"^\s*option\s+register_service_url\s+'([^']*)'\s*$", text, re.M)
    expected_url = ('https://selfsigned.register.freifunk-dresden.de/bot.php?registerkey='
                    + register_prefix.replace('_', ':'))
    if mesh != [expected_mesh] or registration != [expected_url]:
        raise ValueError('ambiguous or mismatched DD build parameters in rootfs')


def check_consistent_images(kernel: bytes, factory_root: bytes, upgrade: bytes) -> int:
    """Check both flashable outputs carry byte-identical SquashFS data."""
    if len(factory_root) < 100 or factory_root[:4] != b'hsqs':
        raise ValueError('factory image lacks valid SquashFS magic/superblock')
    if factory_root[-4:] != b'\xde\xad\xc0\xde':
        raise ValueError('missing factory-only JFFS2 EOF marker')
    squashfs_used = struct.unpack_from('<Q', factory_root, 40)[0]
    if not 96 <= squashfs_used <= len(factory_root) - 4:
        raise ValueError('invalid SquashFS bytes_used in factory payload')
    if upgrade[:len(kernel)] != kernel:
        raise ValueError('factory and sysupgrade contain DIFFERENT MIPS kernels')
    upgrade_root = upgrade[len(kernel):]
    if len(upgrade_root) < squashfs_used or upgrade_root[:4] != b'hsqs':
        raise ValueError('sysupgrade contains no valid SquashFS at the expected position')
    if upgrade_root[:squashfs_used] != factory_root[:squashfs_used]:
        raise ValueError('factory and sysupgrade contain DIFFERENT SquashFS data or credentials')
    return squashfs_used


def check_cpe_factory_vendor(header: bytes, vendor: str) -> None:
    text = (vendor + '\r\n').encode('ascii')
    if header[0x14:0x18 + len(text)] != struct.pack('>I', len(text)) + text:
        raise ValueError('factory vendor metadata mismatch')


def check_cpe_factory_metadata(support: bytes, soft_version: bytes, entries: list[str]) -> None:
    text = ('SupportList:\r\n' + ''.join(entry + '\r\n' for entry in entries)).encode('ascii')
    if support != struct.pack('>II', len(text), 0) + text + b'\xff':
        raise ValueError('factory SupportList mismatch (including order and duplicates)')
    # Legacy safeloader soft-version: 8-byte framing, 12-byte payload and trailer.
    # In particular, there is no modern 4-byte compatibility level.
    if (len(soft_version) != 21 or soft_version[:12] != struct.pack('>II', 12, 0) + b'\xff\0\0\0'
            or soft_version[-1:] != b'\xff'):
        raise ValueError('expected legacy factory soft-version without compatibility level')


def check_cpe_flash_layout(declared: dict, kernel_size: int, start: int, end: int) -> None:
    root_start = (start + kernel_size + 0xffff) & ~0xffff
    expected = {
        'fs-uboot': (0, 0x20000), 'partition-table': (0x20000, 0x2000),
        'default-mac': (0x30000, 0x20), 'product-info': (0x31100, 0x100),
        'signature': (0x32000, 0x400), 'os-image': (start, kernel_size),
        # safeloader stores firmware size minus the absolute rootfs base.
        'file-system': (root_start, end - start - root_start),
        'soft-version': (end, 0x100), 'support-list': (end + 0x1000, 0x400),
        'user-config': (0x7c0000, 0x10000), 'default-config': (0x7d0000, 0x10000),
        'log': (0x7e0000, 0x10000), 'radio': (0x7f0000, 0x10000),
    }
    if (start, end) != (0x40000, 0x7b0000) or declared != expected:
        raise ValueError('unexpected CPE510 safeloader flash partition layout')


def decompress_okli(kernel: bytes) -> bytes:
    offset = 0x3000  # Loader's flash-relative lookup offset from tplink-safeloader-okli.
    header = kernel[offset:offset + 64]
    if kernel[:20] != b'\x7fELF\x01\x02\x01' + b'\0' * 9 + b'\0\x02\0\x08':
        raise ValueError('OKLI kernel lacks big-endian MIPS ELF loader')
    if len(header) != 64 or header[:4] != b'OKLI' or header[28:32] != b'\x05\x05\x02\x03':
        raise ValueError('missing MIPS Linux/LZMA OKLI header at kernel offset 0x3000')
    header_crc, _, size, _, _, data_crc = struct.unpack_from('>6I', header, 4)
    compressed = kernel[offset + 64:offset + 64 + size]
    if (len(compressed) != size or zlib.crc32(compressed) != data_crc
            or zlib.crc32(header[:4] + b'\0' * 4 + header[8:]) != header_crc):
        raise ValueError('invalid OKLI header or payload CRC/length')
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    try:
        plain = decoder.decompress(compressed, max_length=32 * 1024 * 1024)
    except lzma.LZMAError as error:
        raise ValueError('invalid OKLI LZMA stream') from error
    if not decoder.eof or decoder.unused_data:
        raise ValueError('incomplete or overlong OKLI LZMA stream')
    return plain


def parse_appended_dtb(kernel: bytes) -> dict[tuple[bytes, ...], dict[bytes, bytes]]:
    """Read the flattened device tree appended by OpenWrt's append-dtb rule."""
    # The kernel can also include an internal (often empty) fallback tree.
    # Only a valid blob ending exactly at end-of-kernel is the appended tree.
    magic = b'\xd0\x0d\xfe\xed'
    offset = kernel.rfind(magic)
    while offset >= 0:
        dtb = kernel[offset:]
        if len(dtb) >= 40 and struct.unpack_from('>I', dtb, 4)[0] == len(dtb):
            break
        offset = kernel.rfind(magic, 0, offset)
    else:
        raise ValueError('missing appended kernel device tree')
    _, total, tokens, strings, _, version, _, _, str_size, token_size = struct.unpack_from('>10I', dtb)
    end = tokens + token_size
    if not (version == 17 and tokens % 4 == 0 and 40 <= tokens < end <= strings <= strings + str_size <= total):
        raise ValueError('invalid appended device tree header')

    path = ()
    nodes = {}
    while tokens + 4 <= end:
        tag = struct.unpack_from('>I', dtb, tokens)[0]
        tokens += 4
        if tag == 1:  # FDT_BEGIN_NODE
            name_end = dtb.find(b'\0', tokens, end)
            if name_end < 0 or bool(dtb[tokens:name_end]) != bool(path):
                break
            path += (dtb[tokens:name_end],)
            if path in nodes:
                break
            nodes[path] = {}
            tokens = (name_end + 4) & ~3
        elif tag == 2 and path:  # FDT_END_NODE
            path = path[:-1]
        elif tag == 3 and path and tokens + 8 <= end:  # FDT_PROP
            size, name_offset = struct.unpack_from('>II', dtb, tokens)
            tokens += 8
            name_start = strings + name_offset
            name_end = dtb.find(b'\0', name_start, strings + str_size)
            if name_end < 0 or tokens + size > end:
                break
            name = dtb[name_start:name_end]
            if name in nodes[path]:
                break
            nodes[path][name] = dtb[tokens:tokens + size]
            tokens = (tokens + size + 3) & ~3
        elif tag == 4:  # FDT_NOP
            continue
        elif tag == 9 and not path and tokens == end and (b'',) in nodes:  # FDT_END
            return nodes
        else:
            break
    raise ValueError('invalid appended device tree structure')


def check_okli_device_tree(kernel: bytes, compatible: str, calibration_offset: int,
                          radio: tuple[int, int]) -> None:
    nodes = parse_appended_dtb(kernel)
    root = nodes[(b'',)]
    if root.get(b'compatible') != compatible.encode() + b'\0qca,ar9344\0':
        raise ValueError('wrong device tree compatible within decompressed kernel')
    model = f'TP-Link CPE510 {compatible.rsplit("-", 1)[-1]}'.encode() + b'\0'
    if root.get(b'model') != model:
        raise ValueError('wrong device tree model within decompressed kernel')
    wmac = nodes.get((b'', b'ahb', b'wmac@18100000'), {})
    if wmac.get(b'compatible') != b'qca,ar9340-wifi\0' or wmac.get(b'status') != b'okay\0':
        raise ValueError('device tree lacks enabled AR9344 WMAC')
    if (wmac.get(b'freifunk-dresden,art-profile-select') != b''
            or b'freifunk-dresden,art-default-high-power' in wmac
            or calibration_offset != CPE510_DEFAULT_OFFSET):
        raise ValueError('wrong WMAC ART selection capability or default')
    cells = wmac.get(b'nvmem-cells', b'')
    if (wmac.get(b'nvmem-cell-names') != b'mac-address\0calibration\0calibration-alternate\0'
            or len(cells) != 12):
        raise ValueError('WMAC device tree lacks MAC/default/alternate calibration NVMEM cells')
    mac_handle, primary_handle, alternate_handle = (cells[i:i + 4] for i in range(0, 12, 4))
    if len({mac_handle, primary_handle, alternate_handle}) != 3:
        raise ValueError('WMAC NVMEM cells must use distinct phandles')

    partitions = (b'', b'ahb', b'spi@1f000000', b'flash@0', b'partitions')
    art = partitions + (b'partition@7f0000',)
    partition = nodes.get(art, {})
    layout = art + (b'nvmem-layout',)
    if (partition.get(b'label') != b'art\0' or partition.get(b'read-only') != b''
            or partition.get(b'reg') != struct.pack('>II', *radio)
            or nodes.get(layout, {}).get(b'compatible') != b'fixed-layout\0'):
        raise ValueError('WMAC calibration lacks read-only ART partition with fixed NVMEM layout')

    def check_cell(handle: bytes, path: tuple[bytes, ...], reg: tuple[int, int]) -> bool:
        return (handle != b'\0' * 4 and nodes.get(path, {}).get(b'reg') == struct.pack('>II', *reg)
                and [node for node, props in nodes.items() if props.get(b'phandle') == handle] == [path])

    mac_path = partitions + (b'partition@30000', b'nvmem-layout', b'macaddr@8')
    if not check_cell(mac_handle, mac_path, (0x8, 0x6)):
        raise ValueError('WMAC MAC does not reference the stock info NVMEM cell')
    alternate_offset = 0x5000
    for name, handle, offset in (('default', primary_handle, calibration_offset),
                                 ('alternate', alternate_handle, alternate_offset)):
        cell_path = layout + (f'calibration@{offset:x}'.encode(),)
        if offset + 0x440 > radio[1] or not check_cell(handle, cell_path, (offset, 0x440)):
            raise ValueError(f'WMAC {name} calibration does not reference ART offset 0x{offset:x}')


def check_art_capabilities(data: bytes, outdoor_mesh: bool = False) -> None:
    expected = b'wifi5g_art_profile=1\nwifi5g_art_default=standard\n'
    if outdoor_mesh:
        expected += b'wifi5g_outdoor_mesh=1\n'
    if data != expected:
        raise ValueError('rootfs device capabilities do not match the reviewed ART default')


def get_release_file(root: Path, device: dict, kind: str) -> Path:
    entries = list(root.glob(f'*{device["openwrt_device"]}-squashfs-{kind}.bin'))
    if len(entries) != 1 or not entries[0].is_file():
        raise ValueError(f'expected exactly one {device["id"]} {kind} image under {root}; found {entries}')
    return entries[0]


def verify(source: Path, device: dict, lock: dict, out: Path) -> dict:
    if out.exists() and list(out.iterdir()):
        raise ValueError(f'output destination must be empty: {out}')
    if device.get('image_format') != 'tplink-safeloader':
        raise ValueError('no reviewed verifier for this device image format; add one before publishing')
    mesh_key = os.environ.get('FF_MESH_KEY')
    registration_prefix = os.environ.get('FF_REGISTERKEY_PREFIX')
    if not mesh_key or not registration_prefix:
        raise ValueError('DD build parameters must be provided for this image verification')
    target = f"{device['dd_target']}.{device['id']}"
    root = source / 'workdir' / '_output' / target / 'images'
    factory = get_release_file(root, device, 'factory')
    upgrade = get_release_file(root, device, 'sysupgrade')
    if list(root.glob('*initramfs*')):
        raise ValueError('unexpected RAM-only image: FFDD boot requires persistent flash/overlay')
    buildroot = source / 'workdir' / (device['expected_openwrt_rev'][:9] + '.' + device['id'])
    safeloader = buildroot / 'staging_dir/host/bin/tplink-safeloader'
    fwtool = buildroot / 'staging_dir/host/bin/fwtool'
    if not safeloader.is_file() or not fwtool.is_file():
        raise ValueError('missing patched OpenWrt host tools in FFDD buildroot')

    text = run(str(safeloader), '-i', str(factory))  # factory ONLY; -i on sysupgrade crashes old tool
    kernel_format = device.get('kernel_format', 'elf-lzma')
    if kernel_format == 'elf-lzma':
        if text.count(device['factory_support_list']) != 1:
            raise ValueError('factory SupportList mismatch (wrong vendor/model or multiple entries)')
        if not re.search(rf'^Compatibility level: {device["factory_compat_level"]}$', text, re.M):
            raise ValueError('factory software compatibility level does not match device')
    elif kernel_format == 'okli' and device['id'] in CPE510_PROFILES:
        if (device['factory_compat_level'] is not None or device.get('switchable_art_calibration') is not True
                or device.get('calibration_offset') != CPE510_DEFAULT_OFFSET
                or device['compatible'] != 'tplink,' + device['id']):
            raise ValueError('CPE510 profile does not match its reviewed ART default or board identity')
        with factory.open('rb') as file:
            check_cpe_factory_vendor(file.read(0x1014), device['factory_vendor'])
    else:
        raise ValueError('no reviewed verifier for this device kernel format')
    contents = parse_partitions(text, 'Firmware image partitions:')
    declared = parse_partitions(text, '[Partition table]')
    expected_sections = {'partition-table', 'soft-version', 'support-list', 'os-image', 'file-system'}
    if set(contents) != expected_sections:
        raise ValueError(f'unexpected factory payload sections: {contents.keys()}')
    firmware_start, firmware_end = device['firmware_start'], device['firmware_end']
    k_start, k_space = declared['os-image']
    r_start, r_space = declared['file-system']
    if not (firmware_start == k_start < k_start + contents['os-image'][1] <= r_start
            and r_start + contents['file-system'][1] <= r_start + r_space <= firmware_end):
        raise ValueError('factory kernel/rootfs payloads overflow firmware partition or overlap')
    if 'radio' not in declared or declared['radio'][0] < firmware_end:
        raise ValueError('calibration partition boundary missing')
    if 'fs-uboot' not in declared or declared['fs-uboot'][0] != 0:
        raise ValueError('bootloader partition boundary missing')
    if kernel_format == 'okli':
        check_cpe_flash_layout(declared, contents['os-image'][1], firmware_start, firmware_end)

    with tempfile.TemporaryDirectory(prefix='ffdd-firmware-verify-') as directory:
        temp = Path(directory)
        run(str(safeloader), '-x', str(factory), '-d', directory)
        kernel = (temp / 'os-image').read_bytes()
        rootfs = temp / 'file-system'
        if len(kernel) != contents['os-image'][1]:
            raise ValueError('extracted kernel differs from factory payload length')
        if kernel_format == 'okli':
            support = (temp / 'support-list').read_bytes()
            soft_version = (temp / 'soft-version').read_bytes()
            check_cpe_factory_metadata(support, soft_version, device['factory_support_entries'])
            check_okli_device_tree(decompress_okli(kernel), device['compatible'],
                                  device['calibration_offset'], declared['radio'])
        else:
            if kernel[:4] != b'\x7fELF':
                raise ValueError('factory does not carry an ELF kernel')
            locs = [kernel.find(header, 0, 65536) for header in
                    (b'\x6d\x00\x00\x80\x00', b'\x5d\x00\x00\x80\x00')]
            if not any(offset > 0 for offset in locs):
                raise ValueError('no expected compressed ath79 ELF kernel')
            first = min(offset for offset in locs if offset > 0)
            decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            plain = decompressor.decompress(kernel[first:])
            if not decompressor.eof or device['compatible'].encode() not in plain:
                raise ValueError('wrong device tree compatible within decompressed kernel')
        factory_root = rootfs.read_bytes()
        if len(factory_root) != contents['file-system'][1]:
            raise ValueError('extracted filesystem differs from factory payload length')
        # Compare the common kernel and SquashFS, not their differing padding/trailers.
        upgrade_data = upgrade.read_bytes()
        squashfs_used = check_consistent_images(kernel, factory_root, upgrade_data)
        if kernel_format == 'okli':
            for part, payload in [('soft-version', soft_version), ('support-list', support)]:
                offset = declared[part][0] - firmware_start
                if upgrade_data[offset:offset + len(payload)] != payload:
                    raise ValueError(f'sysupgrade {part} does not match factory metadata')
        listings = run('unsquashfs', '-ls', str(rootfs)).splitlines()
        names = [item.removeprefix('squashfs-root/') for item in listings]
        for required in device['required_rootfs_paths']:
            if not any(fnmatch.fnmatchcase(name, required) for name in names):
                raise ValueError(f'missing DD radio/mesh component: {required}')
        version = run('unsquashfs', '-cat', str(rootfs), 'etc/version').strip()
        marker = run('unsquashfs', '-cat', str(rootfs), 'etc/dd-device-build')
        credentials = run('unsquashfs', '-cat', str(rootfs), 'etc/config/credentials')
        if kernel_format == 'okli':
            capabilities = subprocess.check_output(
                ('unsquashfs', '-cat', str(rootfs), 'etc/ddmesh/device-capabilities'), stderr=subprocess.PIPE)
            outdoor_mesh = device.get('experimental_outdoor_mesh') is True
            check_art_capabilities(capabilities, outdoor_mesh)
            if outdoor_mesh:
                config = set((buildroot / '.config').read_text().splitlines())
                if ('CONFIG_PACKAGE_wpad-mesh-mbedtls=y' not in config
                        or 'CONFIG_PACKAGE_wpad-basic-mbedtls=y' in config):
                    raise ValueError('experimental outdoor mesh needs the mesh wpad provider')
                wpad = subprocess.check_output(
                    ('unsquashfs', '-cat', str(rootfs), 'usr/sbin/wpad'), stderr=subprocess.PIPE)
                if b'mesh_dfs_fixed\0' not in wpad:
                    raise ValueError('experimental mesh backend missing from packaged wpad')
        expected_label = f"{lock['version']}-{device['id']}-r{device['revision']}"
        expected_marker = {
            'ffdd_version': lock['version'],
            'device': device['id'],
            'device_revision': f"r{device['revision']}",
            'display_version': expected_label,
            'ffdd_commit': lock['commit_sha'],
        }
        if version != lock['version'] or parse_build_marker(marker) != expected_marker:
            raise ValueError('DD version or device ID/revision/source commit in rootfs differs from reviewed lock')
        check_embedded_credentials(credentials, mesh_key, registration_prefix)
        metadata = temp / 'upgrade.json'
        run(str(fwtool), '-i', str(metadata), str(upgrade))
        info = json.loads(metadata.read_text())
        if info.get('supported_devices') != device.get('supported_devices', [device['compatible']]):
            raise ValueError(f'wrong sysupgrade supported device: {info.get("supported_devices")}')

    out.mkdir(parents=True, exist_ok=True)
    label = f"ffdd-{lock['version']}-{device['id']}-r{device['revision']}"
    files = {}
    for kind, original in [('factory', factory), ('sysupgrade', upgrade)]:
        destination = out / f'{label}-{kind}.bin'
        shutil.copyfile(original, destination)
        files[kind] = {
            'filename': destination.name, 'source_name': original.name,
            'bytes': destination.stat().st_size,
            'sha256': hashlib.sha256(destination.read_bytes()).hexdigest(),
        }
    report = {
        'label': label, 'status': 'UNTESTED-LAB-ONLY', 'official_dd_release': lock['version'],
        'device_revision': device['revision'], 'device': device['id'],
        'dd_tag': lock['tag'], 'dd_tag_object_sha': lock['tag_object_sha'],
        'dd_commit': lock['commit_sha'],
        'build_parameters': 'matched configured GitHub Actions repository inputs; values omitted from report',
        **({'factory_vendor': device['factory_vendor'],
             'factory_support_entries': device['factory_support_entries'],
             'calibration_default_profile': ART_PROFILES[device['calibration_offset']],
             'calibration_profile_offsets': {name: offset for offset, name in ART_PROFILES.items()},
             'calibration_scope': 'ART EEPROM data selection only; no regulatory-domain or DFS override',
            'calibration_offset': device['calibration_offset']} if kernel_format == 'okli'
           else {'factory_support_list': device['factory_support_list']}),
        'factory_compat_level': device['factory_compat_level'],
        'firmware_partition': {'start': firmware_start, 'end': firmware_end},
        'factory_payload': {
            'kernel_base': k_start, 'kernel_bytes': contents['os-image'][1],
            'filesystem_base': r_start, 'filesystem_bytes': contents['file-system'][1],
            'squashfs_used_bytes': squashfs_used,
            'available_bytes_after_rootfs': r_space - contents['file-system'][1],
        },
        'files': files,
    }
    (out / 'build-summary.json').write_text(json.dumps(report, indent=2) + '\n')
    (out / 'SHA256SUMS').write_text(''.join(f'{item["sha256"]}  {item["filename"]}\n'
                                            for item in files.values()))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--device', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    lock = json.loads((REPO / 'upstream.json').read_text())
    device = json.loads((REPO / 'devices' / (args.device + '.json')).read_text())
    print(json.dumps(verify(args.source.resolve(), device, lock, args.out.resolve()), indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        print(f'IMAGE CHECK ERROR: {error}', file=sys.stderr)
        raise SystemExit(1)
