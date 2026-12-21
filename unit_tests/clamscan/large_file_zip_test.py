# Copyright (C) 2026 George Zoulias

"""Validate streaming ZIP64 literal matching and complete member coverage."""

from pathlib import Path
import shlex
import struct
import sys
import unittest
from unittest.mock import patch
import zipfile

sys.path.append('../unit_tests')
import testcase


@unittest.skipUnless(sys.platform.startswith(('linux', 'darwin')) and struct.calcsize('P') == 8,
                     'Large ZIP literal scanning requires 64-bit Linux or macOS')
class TC(testcase.TestCase):
    marker = b'ClamAV harmless ZIP64 regression marker'

    def tearDown(self):
        super().tearDown()
        self.verify_valgrind_log()

    def scan(self, archive, *options):
        db = Path('zip-literal.ndb')
        db.write_text(f'ZipLiteralRegression:0:*:{self.marker.hex()}\n', encoding='ascii')
        args = ' '.join(shlex.quote(str(arg)) for arg in (*options, '-d', db, archive))
        return self.execute_command(
            f'{self.valgrind} {self.valgrind_args} {self.clamscan} --no-summary --large-file-zip {args}'
        )

    def test_complete_zip64_and_chunk_overlap(self):
        archive_path = Path('member.zip')
        with patch.object(zipfile, 'ZIP64_LIMIT', 128):
            with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr('first', b'a' * (256 * 1024 - 3))
                archive.writestr('second', b'b' * 256)
        self.assertIn(b'PK\x06\x06', archive_path.read_bytes())
        result = self.scan(archive_path)
        self.assertEqual(result.ec, 0, result)
        self.assertIn('ZIP literal scan complete (262397 bytes), no match', result.out)

        with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            with archive.open('first', 'w', force_zip64=True) as member:
                member.write(b'a' * (256 * 1024 - 3))
                member.write(self.marker)
                member.write(b'b' * 256)
        result = self.scan(archive_path)
        self.assertEqual(result.ec, 1, result)
        self.assertIn('ZipLiteralRegression.UNOFFICIAL FOUND', result.out)

    def test_clears_overlap_between_members(self):
        archive_path = Path('two-members.zip')
        split = len(self.marker) // 2
        with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('left', self.marker[:split])
            archive.writestr('right', self.marker[split:])
        result = self.scan(archive_path)
        self.assertEqual(result.ec, 0, result)
        self.assertIn('no match', result.out)

    def test_rejects_incomplete_coverage(self):
        archive_path = Path('budget.zip')
        with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('first', b'x' * 700_000)
            archive.writestr('second', b'y' * 700_000)
        for option in ('--max-scansize=1M', '--max-files=1', '--large-file-raw'):
            with self.subTest(option=option):
                result = self.scan(archive_path, option)
                self.assertEqual(result.ec, 2, result)
                self.assertNotIn('no match', result.out)

        unsupported = Path('unsupported.zip')
        with zipfile.ZipFile(unsupported, 'w', compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('clear', b'first ordinary file')
            entry = zipfile.ZipInfo('unsupported')
            entry.compress_type = zipfile.ZIP_LZMA
            archive.writestr(entry, b'second ordinary file')
        result = self.scan(unsupported)
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn('no match', result.out)

        damaged = Path('damaged.zip')
        with zipfile.ZipFile(damaged, 'w') as archive:
            archive.writestr('plain', b'This record has an intact CRC before corruption.')
        data = damaged.read_bytes()
        damaged.write_bytes(data.replace(b'intact CRC', b'broken CRC', 1))
        result = self.scan(damaged)
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn('no match', result.out)

        damaged.write_bytes(data[:-1])
        result = self.scan(damaged)
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn('no match', result.out)
