"""Android-compatible formatting and private package extraction regressions."""
import io
import os
from pathlib import Path, PureWindowsPath
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from supervisor.windows import ext4
from scripts.runtime.windows_image_tools import PACKAGES, extract_selected, install_tools

RUNTIME = Path(__file__).resolve().parents[1] / '.build/windows-runtime'


class Ext4Tests(unittest.TestCase):
    def test_existing_install_is_reused_and_incomplete_install_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Path(temporary)
            for _, _, _, selected in PACKAGES:
                for name in selected:
                    folder = 'etc' if name == 'etc/mke2fs.conf' else 'bin'
                    path = runtime / 'ext4' / folder / Path(name).name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'fixture')
            with mock.patch('scripts.runtime.windows_image_tools.sys.platform', 'win32'), \
                 mock.patch('scripts.runtime.windows_image_tools.urllib.request.urlopen') as download:
                install_tools(runtime)
                (runtime / 'ext4/bin/mke2fs.exe').unlink()
                with self.assertRaisesRegex(RuntimeError, 'Incomplete image tools'):
                    install_tools(runtime)
                download.assert_not_called()

    def test_drive_paths_preserve_spaces_and_unicode(self):
        self.assertEqual(ext4.cygwin_path(Path('D:/firmware trees/한글/volume.img')),
                         '/cygdrive/d/firmware trees/한글/volume.img')
        self.assertEqual(ext4.cygwin_path(PureWindowsPath('C:/')), '/cygdrive/c/')
        with self.assertRaisesRegex(ValueError, 'UNC'):
            ext4.cygwin_path(Path('//server/share/file.img'))

    def test_flags_and_private_environment_match_android_contract(self):
        runner = mock.Mock()
        with mock.patch.object(ext4, 'validate_tools'), \
             mock.patch.object(ext4, 'publish_guest_tree'):
            ext4.make_ext4(Path('C:/runtime'), Path('D:/disk.img'), 'system', 4096,
                           Path('D:/tree path'), run=runner)
        argv = runner.call_args.args[0]
        self.assertEqual(argv[argv.index('-O') + 1],
                         'none,has_journal,extent,filetype,dir_index,sparse_super,large_file,extra_isize')
        self.assertEqual(argv[argv.index('-E') + 1], 'root_owner=0:0')
        self.assertEqual(argv[argv.index('-d') + 1], '/cygdrive/d/tree path')
        self.assertEqual(argv[-2:], ['/cygdrive/d/disk.img', '4096'])
        env = runner.call_args.kwargs['env']
        self.assertEqual(env['MKE2FS_CONFIG'], '/cygdrive/c/runtime/ext4/etc/mke2fs.conf')
        self.assertEqual(env.get('PATH'), os.environ.get('PATH'))

    def test_selected_archive_links_and_duplicates_are_rejected(self):
        for kind in ('symlink', 'duplicate'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                archive = root / 'package.tar.xz'
                name = 'usr/bin/tool.exe'
                with tarfile.open(archive, 'w:xz') as package:
                    entry = tarfile.TarInfo(name)
                    if kind == 'symlink':
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = '../../outside'
                        package.addfile(entry)
                    else:
                        entry.size = 3
                        package.addfile(entry, io.BytesIO(b'one'))
                        package.addfile(entry, io.BytesIO(b'two'))
                (root / 'bin').mkdir()
                with self.assertRaisesRegex(RuntimeError, 'unique regular file'):
                    extract_selected(archive, (name,), root)

    def test_unselected_archive_paths_are_never_written(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'package.tar.xz'
            with tarfile.open(archive, 'w:xz') as package:
                for name in ('../../outside', 'C:/outside', 'usr/bin/CON', 'usr/bin/tool.exe'):
                    entry = tarfile.TarInfo(name)
                    entry.size = 3
                    package.addfile(entry, io.BytesIO(b'abc'))
            (root / 'bin').mkdir()
            extract_selected(archive, ('usr/bin/tool.exe',), root)
            self.assertEqual((root / 'bin/tool.exe').read_bytes(), b'abc')
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['bin', 'package.tar.xz'])

    @unittest.skipUnless(sys.platform == 'win32' and (RUNTIME / 'ext4/bin/mke2fs.exe').is_file(),
                         'private Windows ext4 tools are not installed')
    def test_native_population_features_and_ownership(self):
        def run(argv, *, env=None):
            return subprocess.check_output(argv, env=env, stderr=subprocess.STDOUT, timeout=30)

        with tempfile.TemporaryDirectory(prefix='ext4 한글 space ') as temporary:
            root = Path(temporary)
            tree = root / 'source 한글'
            tree.mkdir()
            content = b'Android ext4 fixture\x00\xff\n'
            (tree / 'payload.bin').write_bytes(content)
            image = root / 'disk 한글.img'
            ext4.make_ext4(RUNTIME, image, 'fixture', 4096, tree, run=run)
            tools = RUNTIME / 'ext4/bin'
            header = run([str(tools / 'dumpe2fs.exe'), '-h', ext4.cygwin_path(image)]).decode()
            features = next(line.split(':', 1)[1].split() for line in header.splitlines()
                            if line.startswith('Filesystem features:'))
            self.assertEqual(set(features), set(ext4.FEATURES.split(',')) - {'none'})
            self.assertIn('Block size:               4096', header)
            self.assertIn('Filesystem volume name:   fixture', header)
            stat = run([str(tools / 'debugfs.exe'), '-R', 'stat /', ext4.cygwin_path(image)]).decode()
            self.assertRegex(stat, r'User:\s+0\s+Group:\s+0')
            output = root / 'payload.out'
            run([str(tools / 'debugfs.exe'), '-R',
                 f'dump /payload.bin "{ext4.cygwin_path(output)}"', ext4.cygwin_path(image)])
            self.assertEqual(output.read_bytes(), content)
            payload = run([str(tools / 'debugfs.exe'), '-R', 'stat /payload.bin',
                           ext4.cygwin_path(image)]).decode()
            self.assertRegex(payload, r'User:\s+0\s+Group:\s+0')
            self.assertRegex(payload, r'Mode:\s+0[67][45][45]')


if __name__ == '__main__':
    unittest.main()
