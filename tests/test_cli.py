from contextlib import redirect_stderr
import io
from pathlib import Path
import tempfile
import unittest

from amx_decompiler.cli import main

class CLITests(unittest.TestCase):
    def test_generated_artifact_cannot_overwrite_input(self):
        for suffix in ('.pawn.json', '.runtime.inc', '.rebuilt.amx'):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / ('source' + suffix)
                source.write_bytes(b'original input must survive even a parse failure')
                output = Path(directory) / 'source.pawn'
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    main([str(source), '-o', str(output), '--compiler', 'unused-compiler'])
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(source.read_bytes(), b'original input must survive even a parse failure')
                self.assertFalse(output.exists())
