# Copyright (C) 2026 George Zoulias

"""Check opt-in scanning of literal signatures in file-backed data."""

from pathlib import Path
import shlex
import struct
import sys
import unittest

sys.path.append('../unit_tests')
import testcase


@unittest.skipUnless(sys.platform.startswith(('linux', 'darwin')) and struct.calcsize('P') == 8,
                     'Raw literal scanning requires 64-bit Linux or macOS')
class TC(testcase.TestCase):
    marker = b'ClamAV harmless raw literal regression marker'
    window = 1024 * 1024

    def tearDown(self):
        super().tearDown()
        self.verify_valgrind_log()

    def scan(self, *args):
        arguments = ' '.join(shlex.quote(str(arg)) for arg in args)
        return self.execute_command(
            f'{self.valgrind} {self.valgrind_args} {self.clamscan} --no-summary {arguments}'
        )

    def test_clean_and_overlap(self):
        db = Path('literal.ndb')
        db.write_text(f'RawLiteralRegression:0:*:{self.marker.hex()}\n', encoding='ascii')
        sample = Path('crosses-window.bin')
        size = self.window + len(self.marker)
        with sample.open('wb') as stream:
            stream.truncate(size)

        result = self.scan('--large-file-raw', '-d', db, sample)
        self.assertEqual(result.ec, 0, result)
        self.assertIn(f'Raw literal scan complete ({size} bytes), no match', result.out)

        with sample.open('r+b') as stream:
            stream.seek(self.window - 2)
            stream.write(self.marker)

        result = self.scan('--large-file-raw', '-d', db, sample)
        self.assertEqual(result.ec, 1, result)
        self.verify_output(result.out, expected=['RawLiteralRegression.UNOFFICIAL FOUND'])

    def test_rejects_unsupported_scans(self):
        db = Path('strict.ndb')
        db.write_text(f'RawLiteralRegression:0:*:{self.marker.hex()}\n', encoding='ascii')
        sample = Path('over-budget.bin')
        with sample.open('wb') as stream:
            stream.truncate(self.window + 1)

        cases = (
            ('--max-scansize=1M', '-d', db, sample),
            ('--max-filesize=1M', '-d', db, sample),
            ('-d', db, '-'),
            ('-d', db, '.'),
            ('-d', db, '-d', db, sample),
            (sample,),
        )
        for args in cases:
            with self.subTest(args=args):
                result = self.scan('--large-file-raw', *args)
                self.assertEqual(result.ec, 2, result)
                self.assertNotIn('no match', result.out)

        for unsupported in (
            'Unsupported:1:*:414243',
            'Unsupported:0:42:414243',
            'Unsupported:0:*:41??43',
            'Unsupported:0:*:414243:1',
            'Unsupported:0:*:414243\0',
        ):
            with self.subTest(signature=unsupported):
                mixed = Path('mixed.ndb')
                mixed.write_text(db.read_text(encoding='ascii') + unsupported, encoding='ascii')
                result = self.scan('--large-file-raw', '-d', mixed, sample)
                self.assertEqual(result.ec, 2, result)
                self.assertNotIn('no match', result.out)
