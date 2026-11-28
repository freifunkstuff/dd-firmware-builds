"""Fast offline checks for image consistency and exact build parameters."""

import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
import unittest
import zlib

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'scripts'))
from verify_images import (check_art_capabilities, check_consistent_images, check_cpe_factory_metadata,
                           check_cpe_factory_vendor, check_embedded_credentials, check_okli_device_tree,
                           decompress_okli, parse_build_marker)


def u32(*values):
    return struct.pack(f'>{len(values)}I', *values)


def device_tree(hardware=1, *, handles=(1, 2, 3), high_power_flag=False, has_selector=True,
                read_only=True, extra_compatible=b'', mac_offset=8):
    """Minimal appended FDT matching the CPE ART and info phandle topology."""
    strings = bytearray()

    def pad(data):
        return data + b'\0' * (-len(data) % 4)

    def node(name, props=(), children=()):
        result = u32(1) + pad(name + b'\0')
        for key, data in props:
            result += u32(3, len(data), len(strings)) + pad(data)
            strings.extend(key + b'\0')
        return result + b''.join(children) + u32(2)

    wmac_props = [(b'compatible', b'qca,ar9340-wifi\0'), (b'status', b'okay\0'),
                  (b'nvmem-cells', u32(*handles)),
                  (b'nvmem-cell-names', b'mac-address\0calibration\0calibration-alternate\0')]
    if has_selector:
        wmac_props.append((b'freifunk-dresden,art-profile-select', b''))
    if high_power_flag:
        wmac_props.append((b'freifunk-dresden,art-default-high-power', b''))
    wmac = node(b'wmac@18100000', wmac_props)
    art_props = [(b'label', b'art\0'), (b'reg', u32(0x7f0000, 0x10000))]
    if read_only:
        art_props.append((b'read-only', b''))
    art = node(b'partition@7f0000', art_props, [
        node(b'nvmem-layout', [(b'compatible', b'fixed-layout\0')], [
            node(b'calibration@1000', [(b'phandle', u32(2)), (b'reg', u32(0x1000, 0x440))]),
            node(b'calibration@5000', [(b'phandle', u32(3)), (b'reg', u32(0x5000, 0x440))]),
        ]),
    ])
    info = node(b'partition@30000', children=[node(b'nvmem-layout', children=[
        node(b'macaddr@8', [(b'phandle', u32(1)), (b'reg', u32(mac_offset, 0x6))]),
    ])])
    flash = node(b'spi@1f000000', children=[node(b'flash@0', children=[
        node(b'partitions', children=[info, art]),
    ])])
    tokens = node(b'', [(b'compatible', f'tplink,cpe510-v{hardware}\0qca,ar9344\0'.encode() + extra_compatible),
                        (b'model', f'TP-Link CPE510 v{hardware}\0'.encode())],
                  [node(b'ahb', children=[wmac, flash])]) + u32(9)
    string_start = 56 + len(tokens)
    return (u32(0xd00dfeed, string_start + len(strings), 56, string_start, 40, 17, 16, 0,
                len(strings), len(tokens)) + b'\0' * 16 + tokens + strings)


def okli_kernel(plain):
    payload = lzma.compress(plain, format=lzma.FORMAT_ALONE)
    header = (b'OKLI' + u32(0, 0, len(payload), 0x80060000, 0x80060000, zlib.crc32(payload))
              + b'\x05\x05\x02\x03' + b'\0' * 32)
    header = header[:4] + u32(zlib.crc32(header)) + header[8:]
    elf = b'\x7fELF\x01\x02\x01' + b'\0' * 9 + b'\0\x02\0\x08'
    return elf.ljust(0x3000, b'\0') + header + payload


class ImageSafetyTests(unittest.TestCase):
    def test_rootfs_payload_must_match_sysupgrade(self):
        kernel = b'\x7fELF' + b'K' * 120
        squashfs = bytearray(b'hsqs' + b'\x00' * 120)
        struct.pack_into('<Q', squashfs, 40, 110)
        factory_root = bytes(squashfs) + b'\xff' * 24 + b'\xde\xad\xc0\xde'
        sysupgrade = kernel + bytes(squashfs) + b'\xff' * 24 + b'\xff' * 4 + b'FWTOOL'
        self.assertEqual(check_consistent_images(kernel, factory_root, sysupgrade), 110)
        corrupt = bytearray(sysupgrade)
        corrupt[len(kernel) + 60] ^= 1
        with self.assertRaisesRegex(ValueError, 'DIFFERENT SquashFS'):
            check_consistent_images(kernel, factory_root, bytes(corrupt))
        with self.assertRaisesRegex(ValueError, 'DIFFERENT MIPS'):
            check_consistent_images(b'BAD' + kernel, factory_root, sysupgrade)

    def test_cpe_profiles_match_pinned_openwrt_metadata(self):
        # SHA-256 of the exact "SupportList:\r\n" text from tplink-safeloader.c
        # at firmware-utils c42a3bc53da869d02c8ae4d62b3b08a95ff5833f.
        pinned = [
            ('d7e6a46527fde6827874b378777eb589b5181f4fe09687fd7a459636fb36c76f', 'cpe510', 0x1000),
            ('4948c6e5c1cdb1993fde9b8cafb1a69277dc573172e5fa3ada77727597577030', 'cpe510-v2', 0x1000),
            ('28d89bf08f0b8c0b805c483be516d8dafe2f020e34708edb00838440cab36a5d', None, 0x1000),
        ]
        for hardware, (digest, alias, default) in enumerate(pinned, start=1):
            with self.subTest(hardware=hardware):
                ident = f'cpe510-v{hardware}'
                profile = json.loads((REPO / 'devices' / f'{ident}.json').read_text())
                self.assertEqual(profile['id'], ident)
                self.assertEqual(profile['openwrt_device'], f'tplink_{ident}')
                self.assertEqual(profile['compatible'], f'tplink,{ident}')
                self.assertEqual(profile['expected_openwrt_rev'], 'v25.12.4')
                self.assertEqual(profile['supported_devices'], [f'tplink,{ident}'] + ([alias] if alias else []))
                self.assertEqual(profile['calibration_offset'], default)
                self.assertIs(profile['switchable_art_calibration'], True)
                self.assertIsNone(profile['factory_compat_level'])
                self.assertEqual((profile['firmware_start'], profile['firmware_end']), (0x40000, 0x7b0000))
                vendor = f'CPE510(TP-LINK|UN|N300-5):{hardware}.0\r\n'.encode()
                preamble = bytes(0x14) + u32(len(vendor))
                check_cpe_factory_vendor(preamble + vendor, profile['factory_vendor'])
                with self.assertRaisesRegex(ValueError, 'vendor metadata mismatch'):
                    check_cpe_factory_vendor(preamble + vendor[:-3], profile['factory_vendor'])
                entries = profile['factory_support_entries']
                text = ('SupportList:\r\n' + ''.join(entry + '\r\n' for entry in entries)).encode()
                self.assertEqual(hashlib.sha256(text).hexdigest(), digest)
                if hardware == 3:
                    self.assertEqual(entries[-3:], [
                        'CPE510(TP-LINK|UN|N300-5|00000000):3.20',
                        'CPE510(TP-LINK|US|N300-5|55530000):3.20',
                        'CPE510(TP-LINK|EU|N300-5|45550000):3.20',
                    ])

    def test_cpe_support_list_requires_exact_order_duplicates_and_legacy_version(self):
        entries = ['CPE510:1.0', 'CPE510:1.1', 'CPE510:1.1', 'CPE520:1.1']
        text = ('SupportList:\r\n' + ''.join(line + '\r\n' for line in entries)).encode()
        support = u32(len(text), 0) + text + b'\xff'
        version = u32(12, 0) + b'\xff' + b'\0' * 11 + b'\xff'
        check_cpe_factory_metadata(support, version, entries)
        for wrong in [entries[:-1], [entries[1], entries[0], *entries[2:]], list(dict.fromkeys(entries))]:
            with self.assertRaisesRegex(ValueError, 'SupportList mismatch'):
                check_cpe_factory_metadata(support, version, wrong)
        with self.assertRaisesRegex(ValueError, 'legacy factory soft-version'):
            check_cpe_factory_metadata(support, u32(16, 0) + version[8:-1] + u32(1) + b'\xff', entries)

    def test_cpe_okli_header_and_payload_crc_are_checked(self):
        kernel = okli_kernel(b'MIPS kernel' + device_tree())
        self.assertEqual(decompress_okli(kernel), b'MIPS kernel' + device_tree())
        with self.assertRaisesRegex(ValueError, 'header at kernel offset'):
            decompress_okli(kernel[:0x3000] + b'\0' + kernel[0x3000:])
        for offset in [0x3004, 0x3040]:
            corrupt = bytearray(kernel)
            corrupt[offset] ^= 1
            with self.assertRaisesRegex(ValueError, 'CRC/length'):
                decompress_okli(bytes(corrupt))

    def test_cpe_wmac_must_reference_expected_default_and_alternate_art_cells(self):
        radio = (0x7f0000, 0x10000)
        default = 0x1000
        for hardware in [1, 2, 3]:
            with self.subTest(hardware=hardware):
                compatible = f'tplink,cpe510-v{hardware}'
                check_okli_device_tree(device_tree(hardware), compatible, default, radio)
                with self.assertRaisesRegex(ValueError, f'default calibration.*0x{default:x}'):
                    check_okli_device_tree(device_tree(hardware, handles=(1, 3, 2)), compatible, default, radio)
                with self.assertRaisesRegex(ValueError, 'alternate calibration'):
                    check_okli_device_tree(device_tree(hardware, handles=(1, 2, 99)),
                                           compatible, default, radio)
                with self.assertRaisesRegex(ValueError, 'distinct phandles'):
                    check_okli_device_tree(device_tree(hardware, handles=(1, 2, 2)),
                                           compatible, default, radio)
                with self.assertRaisesRegex(ValueError, 'capability or default'):
                    check_okli_device_tree(device_tree(hardware, high_power_flag=True),
                                           compatible, default, radio)
                with self.assertRaisesRegex(ValueError, 'capability or default'):
                    check_okli_device_tree(device_tree(hardware, has_selector=False), compatible, default, radio)
                with self.assertRaisesRegex(ValueError, 'read-only ART'):
                    check_okli_device_tree(device_tree(hardware, read_only=False), compatible, default, radio)
                with self.assertRaisesRegex(ValueError, 'stock info NVMEM'):
                    check_okli_device_tree(device_tree(hardware, mac_offset=9), compatible, default, radio)
        with self.assertRaisesRegex(ValueError, 'wrong device tree compatible'):
            check_okli_device_tree(device_tree(3), 'tplink,cpe510-v2', 0x1000, radio)
        with self.assertRaisesRegex(ValueError, 'wrong device tree compatible'):
            check_okli_device_tree(device_tree(2, extra_compatible=b'tplink,cpe510-v3\0'),
                                   'tplink,cpe510-v2', 0x1000, radio)

    def test_cpe_capabilities_must_match_exact_rom_default(self):
        standard = b'wifi5g_art_profile=1\nwifi5g_art_default=standard\n'
        high_power = b'wifi5g_art_profile=1\nwifi5g_art_default=high-power\n'
        check_art_capabilities(standard)
        for data in [b'', high_power, standard + standard, standard.replace(b'\n', b'\r\n')]:
            with self.assertRaisesRegex(ValueError, 'device capabilities'):
                check_art_capabilities(data)

    def test_unique_nonempty_parameters_must_match_embedded_values(self):
        valid = ("config registration 'registration'\n"
                 "\toption register_service_url 'https://selfsigned.register.freifunk-dresden.de/bot.php?registerkey=abc:def'\n"
                 "config network 'network'\n\toption wifi_mesh_key 'example-mesh-value'\n")
        check_embedded_credentials(valid, 'example-mesh-value', 'abc_def')
        with self.assertRaisesRegex(ValueError, 'mismatched'):
            check_embedded_credentials(valid.replace('registerkey=abc:def', 'registerkey=WRONG'),
                                       'example-mesh-value', 'abc_def')
        with self.assertRaisesRegex(ValueError, 'mismatched'):
            check_embedded_credentials(valid + "option wifi_mesh_key 'OTHER'\n",
                                       'example-mesh-value', 'abc_def')
        with self.assertRaisesRegex(ValueError, 'mismatched'):
            check_embedded_credentials(valid.replace('example-mesh-value', 'DIFFERENT'),
                                       'example-mesh-value', 'abc_def')
        with self.assertRaisesRegex(ValueError, 'missing'):
            check_embedded_credentials(valid, '', '')

    def test_marker_must_include_unique_exact_provenance(self):
        s=('ffdd_version=9.1.0\ndevice=f52-outdoor-v1\ndevice_revision=r1\n'
           'display_version=9.1.0-f52-outdoor-v1-r1\nffdd_commit='+'a'*40+'\n')
        self.assertEqual(parse_build_marker(s)['ffdd_commit'], 'a'*40)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            parse_build_marker(s+'device=f52-outdoor-v1\n')
        with self.assertRaisesRegex(ValueError, 'missing or unexpected'):
            parse_build_marker(s.replace('ffdd_commit='+'a'*40+'\n',''))


if __name__ == '__main__':
    unittest.main()
