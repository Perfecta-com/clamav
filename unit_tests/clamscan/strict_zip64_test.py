# Copyright (C) 2026 George Zoulias

import mmap
import re
import shlex
import sys
from pathlib import Path
from unittest.mock import patch
import zipfile

sys.path.append('../unit_tests')
import testcase


def reclaim_release_ends(size, maxpatlen, page):
    """Return where mid-file page releases end, following cli_scan_fmap()."""
    scanbuff = 131072  # SCANBUFF
    batch = 8 * 1024 * 1024  # reclaim batch size
    ends = []
    offset = released = 0
    while offset + scanbuff < size:
        consumed = offset + scanbuff - maxpatlen
        consumed -= consumed % page
        if consumed - released >= batch:
            ends.append(consumed)
            released = consumed
        offset += scanbuff - maxpatlen
    return ends


class TC(testcase.TestCase):
    marker = b'Native ZIP64 test marker'

    def scan(self, path, *options):
        database = Path('native-zip64.ndb')
        database.write_text(
            f'NativeZip64:0:EOF-{len(self.marker)}:{self.marker.hex()}\n',
            encoding='ascii',
        )
        args = ' '.join(shlex.quote(str(value)) for value in ('-d', database, *options, path))
        return self.execute_command(
            f'{self.valgrind} {self.valgrind_args} {self.clamscan} --no-summary {args}'
        )

    def tearDown(self):
        super().tearDown()
        self.verify_valgrind_log()

    def archive(self, path, marked=False, compression=zipfile.ZIP_DEFLATED):
        with patch.object(zipfile, 'ZIP64_LIMIT', 128):
            with zipfile.ZipFile(path, 'w', compression=compression) as archive:
                archive.writestr('control.bin', b'x' * 2048)
                archive.writestr('last.bin', b'y' * 2048 + (self.marker if marked else b'clean'))
        self.assertIn(b'PK\x06\x06', path.read_bytes())

    def test_native_zip64_uses_regular_signature_engine(self):
        path = Path('native.zip')
        self.archive(path)
        result = self.scan(path, '--strict-coverage', '--debug')
        self.assertEqual(result.ec, 0, result)
        self.assertIn('ZIP64 native member 2 CRC verified', result.err + result.out)
        self.archive(path, marked=True)
        result = self.scan(path, '--strict-coverage')
        self.assertEqual(result.ec, 1, result)
        self.assertIn('NativeZip64.UNOFFICIAL FOUND', result.out)

    def test_native_zip64_errors_and_limits_cannot_clear(self):
        path = Path('damaged.zip')
        self.archive(path)
        content = bytearray(path.read_bytes())
        central = content.index(b'PK\x01\x02')
        content[central + 16] ^= 1
        path.write_bytes(content)
        result = self.scan(path, '--strict-coverage')
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn(': OK', result.out)

        self.archive(path, compression=zipfile.ZIP_LZMA)
        result = self.scan(path, '--strict-coverage')
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn(': OK', result.out)

        self.archive(path)
        result = self.scan(path, '--strict-coverage', '--max-files=1')
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn(': OK', result.out)

    def test_large_mode_checks_ordinary_zip_members_too(self):
        path = Path('ordinary.zip')
        with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('member.bin', b'x' * 2048 + self.marker)
        self.assertNotIn(b'PK\x06\x06', path.read_bytes())
        result = self.scan(path, '--large-files', '--debug')
        self.assertEqual(result.ec, 1, result)
        self.assertIn('ZIP64 native member 1 CRC verified', result.err + result.out)

        with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('member.bin', bytes(9 * 1024 * 1024) + self.marker)
        result = self.scan(path, '--large-files', '--debug')
        self.assertEqual(result.ec, 1, result)
        self.assertIn('File-backed snapshot complete:', result.err + result.out)
        self.assertIn('ZIP64 native member 1 CRC verified', result.err + result.out)

        with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_LZMA) as archive:
            archive.writestr('member.bin', b'clean' * 1024)
        result = self.scan(path, '--large-files')
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn(': OK', result.out)

    def test_strict_file_limit_preserves_default_behavior(self):
        path = Path('limit.bin')
        path.write_bytes(b'a' * 512)
        ordinary = self.scan(path, '--max-filesize=1')
        self.assertEqual(ordinary.ec, 0, ordinary)
        strict = self.scan(path, '--strict-coverage', '--max-filesize=1')
        self.assertEqual(strict.ec, 2, strict)
        self.assertNotIn(': OK', strict.out)

    def test_large_mode_uses_file_backed_input_and_checks_budget(self):
        path = Path('snapshot.bin')
        with path.open('wb') as output:
            output.truncate(9 * 1024 * 1024)
        with path.open('r+b') as output:
            output.seek(-len(self.marker), 2)
            output.write(self.marker)
        result = self.scan(path, '--large-files', '--debug')
        self.assertEqual(result.ec, 1, result)
        self.assertIn('File-backed snapshot complete: 9437184 bytes', result.err + result.out)
        self.assertIn('NativeZip64.UNOFFICIAL FOUND', result.out)

        result = self.scan(path, '--large-files', '--max-scansize=1M')
        self.assertEqual(result.ec, 2, result)
        self.assertNotIn(': OK', result.out)

    def test_scan_totals_include_each_input(self):
        database = Path('totals.ndb')
        database.write_text(f'NoMatch:0:*:{self.marker.hex()}\n', encoding='ascii')
        paths = [Path('first.bin'), Path('second.bin')]
        for path in paths:
            path.write_bytes(bytes(1024))
        args = ' '.join(shlex.quote(str(value)) for value in ('-d', database, *paths))
        result = self.execute_command(
            f'{self.valgrind} {self.valgrind_args} {self.clamscan} {args}'
        )
        self.assertEqual(result.ec, 0, result)
        self.assertIn('Scanned files: 2', result.out)
        self.assertIn('Data scanned: 2.00 KiB', result.out)

    def test_snapshot_reclaim_preserves_boundary_and_eof_matches(self):
        path = Path('reclaim-boundary.bin')
        size = 17 * 1024 * 1024
        block = bytes(range(256)) * 4096
        with path.open('wb') as stream:
            for _ in range(17):
                stream.write(block)
        # The unrestricted signature permits every marker placement.
        database = Path('reclaim.ndb')
        database.write_text(f'ReclaimBoundary:0:*:{self.marker.hex()}\n', encoding='ascii')
        args = ' '.join(shlex.quote(str(value)) for value in
                        ('-d', database, '--large-files', '--max-scansize=256M', path))
        result = self.execute_command(
            f'{self.valgrind} {self.valgrind_args} {self.clamscan} --no-summary --debug {args}'
        )
        self.assertEqual(result.ec, 0, result)
        if sys.platform.startswith('linux') or sys.platform == 'darwin':
            self.check_release_report(result.err + result.out, size)
        # The scan step depends on the longest loaded pattern, including the
        # built-in file type signatures, and releases end on a page boundary.
        maxpatlen = re.search(r'GENERIC: .* maxpatlen (\d+)', result.err + result.out)
        self.assertIsNotNone(maxpatlen)
        ends = reclaim_release_ends(size, int(maxpatlen.group(1)), mmap.PAGESIZE)
        self.assertGreaterEqual(len(ends), 2, ends)
        # Place markers across the offsets where two releases end, and in the
        # final partial batch. Each is matched before its pages are released,
        # so this does not test matching after a release.
        straddling = [end - len(self.marker) // 2 for end in ends[:2]]
        for offset in (*straddling, size - len(self.marker)):
            with self.subTest(offset=offset):
                with path.open('r+b') as stream:
                    stream.seek(offset)
                    previous = stream.read(len(self.marker))
                    stream.seek(offset)
                    stream.write(self.marker)
                result = self.execute_command(
                    f'{self.valgrind} {self.valgrind_args} {self.clamscan} --no-summary {args}'
                )
                self.assertEqual(result.ec, 1, result)
                self.assertIn('ReclaimBoundary.UNOFFICIAL FOUND', result.out)
                with path.open('r+b') as stream:
                    stream.seek(offset)
                    stream.write(previous)

    def check_release_report(self, output, size):
        report = re.search(r'Snapshot page release: attempts=(\d+) successes=(\d+) '
                           r'failures=(\d+) bytes=(\d+) last_errno=(\d+)', output)
        self.assertIsNotNone(report)
        attempts, successes, failures, released, last_errno = map(int, report.groups())
        self.assertGreater(attempts, 0)
        self.assertEqual((successes, failures, last_errno), (attempts, 0, 0))
        calls = re.findall(r'fmap_release_snapshot_pages: offset=(\d+) length=(\d+) '
                           r'mapped=(\d+) result=0', output)
        self.assertEqual(len(calls), attempts)
        self.assertEqual(sum(int(length) for _, length, _ in calls), released)
        for offset, length, mapped in (map(int, call) for call in calls):
            self.assertEqual(offset % mmap.PAGESIZE, 0)
            self.assertGreater(length, 0)
            self.assertLessEqual(offset + length, mapped)
            self.assertEqual(mapped, size)
        # Each release covers only bytes the matcher had already scanned.
        consumed = re.findall(r'releasing consumed range (\d+)-(\d+), scanned through (\d+)', output)
        self.assertEqual(len(consumed), attempts)
        for (start, end, scanned), (offset, length, _) in zip(consumed, calls):
            self.assertLessEqual(int(end), int(scanned))
            self.assertGreaterEqual(int(offset), int(start))
            self.assertLessEqual(int(offset) + int(length), int(end))

    def test_normalization_limit_is_not_a_clean_result(self):
        path = Path('plain.txt')
        path.write_bytes(b'Harmless plain text.\n' * 100)
        ordinary = self.scan(path, '--max-scriptnormalize=1')
        self.assertEqual(ordinary.ec, 0, ordinary)
        for mode in ('--strict-coverage', '--large-files'):
            result = self.scan(path, mode, '--max-scriptnormalize=1')
            self.assertEqual(result.ec, 2, result)
            self.assertNotIn(': OK', result.out)

    def test_large_normalized_text_matches_from_file_backed_map(self):
        path = Path('large-text.txt')
        tail = b'NORMALIZED-TAIL'
        with path.open('wb') as stream:
            for _ in range(9):
                stream.write(b'A' * (1024 * 1024))
            stream.write(tail)
        database = Path('normalized.ndb')
        database.write_text(f'NormalizedTail:7:EOF-{len(tail)}:{tail.lower().hex()}\n', encoding='ascii')
        args = ' '.join(shlex.quote(str(value)) for value in ('-d', database, '--large-files', '--debug', path))
        result = self.execute_command(
            f'{self.valgrind} {self.valgrind_args} {self.clamscan} {args}'
        )
        self.assertEqual(result.ec, 1, result)
        self.assertIn('NormalizedTail.UNOFFICIAL FOUND', result.out)
        self.assertGreaterEqual((result.err + result.out).count('File-backed snapshot complete:'), 2)
