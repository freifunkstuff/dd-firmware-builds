"""Fast offline checks for image consistency and exact build parameters."""

import lzma
from pathlib import Path
import struct
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from verify_images import (check_consistent_images, check_cpe_factory_metadata, check_embedded_credentials,
                           check_okli_device_tree, decompress_okli, parse_build_marker)


def u32(*values):
    return struct.pack(f'>{len(values)}I', *values)


def device_tree(selected_handle, *, compatible=b'tplink,cpe510-v1'):
    """Minimal appended FDT with both primary and secondary ART cells."""
    strings = bytearray()

    def pad(data):
        return data + b'\0' * (-len(data) % 4)

    def node(name, props=(), children=()):
        result = u32(1) + pad(name + b'\0')
        for key, data in props:
            result += u32(3, len(data), len(strings)) + pad(data)
            strings.extend(key + b'\0')
        return result + b''.join(children) + u32(2)

    wmac = node(b'wmac@18100000', [(b'nvmem-cells', u32(1, selected_handle)),
                                   (b'nvmem-cell-names', b'mac-address\0calibration\0')])
    art = node(b'partition@7f0000', [(b'label', b'art\0'), (b'reg', u32(0x7f0000, 0x10000))], [
        node(b'nvmem-layout', children=[
            node(b'calibration@1000', [(b'phandle', u32(2)), (b'reg', u32(0x1000, 0x440))]),
            node(b'calibration@5000', [(b'phandle', u32(3)), (b'reg', u32(0x5000, 0x440))]),
        ]),
    ])
    tokens = node(b'', [(b'compatible', compatible + b'\0')], [node(b'ahb', children=[wmac, art])]) + u32(9)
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
        kernel = okli_kernel(b'MIPS kernel' + device_tree(3))
        self.assertEqual(decompress_okli(kernel), b'MIPS kernel' + device_tree(3))
        with self.assertRaisesRegex(ValueError, 'header at kernel offset'):
            decompress_okli(kernel[:0x3000] + b'\0' + kernel[0x3000:])
        for offset in [0x3004, 0x3040]:
            corrupt = bytearray(kernel)
            corrupt[offset] ^= 1
            with self.assertRaisesRegex(ValueError, 'CRC/length'):
                decompress_okli(bytes(corrupt))

    def test_cpe_wmac_must_reference_requested_calibration_not_just_contain_it(self):
        device = 'tplink,cpe510-v1'
        radio = (0x7f0000, 0x10000)
        check_okli_device_tree(device_tree(3), device, 0x5000, radio)
        for chosen in [2, 99]:  # Primary calibration or a dangling phandle.
            with self.assertRaisesRegex(ValueError, 'ART offset 0x5000'):
                check_okli_device_tree(device_tree(chosen), device, 0x5000, radio)
        with self.assertRaisesRegex(ValueError, 'wrong device tree compatible'):
            check_okli_device_tree(device_tree(3, compatible=b'wrong,tplink,cpe510-v1'), device, 0x5000, radio)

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
