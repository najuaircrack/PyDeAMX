from pathlib import Path
import unittest

from amx_decompiler.gui import build_cli_args


class GUIArgumentTests(unittest.TestCase):
    def test_build_cli_args_preserves_gui_options(self):
        args = build_cli_args(
            Path('input.amx'),
            Path('out/recovered.pwn'),
            [Path('include'), Path('vendor')],
            Path('pawncc.exe'),
            backend='explicit',
            no_debug=True,
            inspect=True,
            library_names=['open.mp', 'streamer'],
            single_file=True,
            timeout=45,
        )
        self.assertEqual(args[:3], ['-m', 'amx_decompiler', 'input.amx'])
        self.assertIn('--backend', args)
        self.assertIn('explicit', args)
        self.assertEqual(args.count('-I'), 2)
        self.assertEqual(args.count('--library'), 2)
        self.assertIn('--compiler', args)
        self.assertIn('--no-debug', args)
        self.assertIn('--inspect', args)
        self.assertIn('--single-file', args)
        self.assertEqual(args[-2:], ['--timeout', '45'])


if __name__ == '__main__':
    unittest.main()
