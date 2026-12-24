"""Offline release order tests using only synthetic data. No private key required."""
from pathlib import Path
from unittest import mock
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import hashlib
import importlib.util
import os
import subprocess
import unittest

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('windows_package', root/'Windows/package.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class WindowsRelease(unittest.TestCase):
    def test_abort(self):
        for stop in (1, 2, 3, 4, 5):
            with self.subTest(failed_step=stop), TemporaryDirectory() as work:
                tmp = Path(work)
                (tmp/('dotnet.exe' if os.name == 'nt' else 'dotnet')).touch()
                compiler = tmp/'sdk/test/Roslyn/bincore/csc.dll'
                compiler.parent.mkdir(parents=True)
                compiler.touch()
                core = tmp/'test-data'
                core.write_bytes(b'engine input')
                args = SimpleNamespace(sdk=tmp, sdk_version='test', ref=tmp, output=tmp/'release',
                                       engine=core, engine_sha256=release.digest(core), unsigned=False,
                                       signtool=tmp/'signtool.exe', certificate='test-certificate',
                                       timestamp='https://invalid.example')
                sequence = []
                def operation(argv, **kwargs):
                    self.assertTrue(kwargs['check'])
                    if argv[0] == args.signtool:
                        sequence.append((argv[1], argv[-1].name))
                        if argv[1] == 'verify':
                            self.assertTrue({'/pa','/all','/tw'} <= set(argv))
                        else:
                            self.assertTrue({'/sha1','/tr','/td','/fd','SHA256'} <= set(argv))
                    else:
                        sequence.append(('compile','DomSet.exe'))
                        self.assertIn(release.digest(core),Path(next(str(a) for a in argv if str(a).endswith('Binary.cs'))).read_text())
                    if len(sequence)==stop:
                        raise subprocess.CalledProcessError(2, 'test')
                with mock.patch.object(subprocess,'run',side_effect=operation):
                    with self.assertRaises(subprocess.CalledProcessError):
                        release.package(args)
                expected = [('sign','DomSetEngine.exe'),('verify','DomSetEngine.exe'),
                            ('compile','DomSet.exe'),('sign','DomSet.exe'),('verify','DomSet.exe')]
                self.assertEqual(sequence, expected[:stop])
                self.assertEqual(list(args.output.iterdir()), [])
                self.assertEqual(hashlib.sha256(core.read_bytes()).hexdigest().upper(), args.engine_sha256)

if __name__ == '__main__':
    unittest.main()
