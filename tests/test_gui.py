from pathlib import Path
import io
import queue
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from amx_decompiler.gui import RecoveryGUI, build_cli_args


class GUIArgumentTests(unittest.TestCase):
    def test_gui_rejects_nonfinite_timeout_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'input.amx'
            binary.write_bytes(b'input')
            variable = lambda value: SimpleNamespace(get=lambda: value)
            gui = SimpleNamespace(process=None, input_var=variable(str(binary)),
                                  output_var=variable(''), compiler_var=variable(''))
            for timeout in ('nan', 'inf', '-inf', '0'):
                with self.subTest(timeout=timeout):
                    gui.timeout_var = variable(timeout)
                    errors = SimpleNamespace(showerror=Mock())
                    with patch('amx_decompiler.gui.messagebox', errors):
                        RecoveryGUI._start(gui)
                    errors.showerror.assert_called_once()

    def test_reader_closes_pipe_and_reports_completion(self):
        reader = SimpleNamespace(events=queue.Queue())
        process = SimpleNamespace(stdout=io.StringIO('Loading AMX: test\nReport: output\n'), wait=lambda: 0)
        RecoveryGUI._read_process(reader, process)
        self.assertTrue(process.stdout.closed)
        self.assertEqual(list(reader.events.queue), [('output', 'Loading AMX: test'),
                                                   ('output', 'Report: output'), ('done', 0)])

    def test_reader_error_still_reports_completion(self):
        class BrokenPipe(io.StringIO):
            def __next__(self):
                raise OSError('closed stream')

        reader = SimpleNamespace(events=queue.Queue())
        process = SimpleNamespace(stdout=BrokenPipe(), wait=lambda: 1)
        RecoveryGUI._read_process(reader, process)
        self.assertTrue(process.stdout.closed)
        self.assertEqual(list(reader.events.queue)[-1], ('done', 1))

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
