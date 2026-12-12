"""Native Tkinter interface for the DeAMX recovery command."""

from __future__ import annotations

import argparse
import math
from pathlib import Path
import os
import queue
import subprocess
import sys
import threading
import time
from typing import Sequence

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from tkinter.scrolledtext import ScrolledText
except ImportError:  # pragma: no cover - depends on the Python installation
    tk = None
    filedialog = messagebox = ttk = ScrolledText = None


def build_cli_args(
    input_path: Path,
    output_path: Path | None = None,
    include_paths: Sequence[Path] = (),
    compiler: Path | None = None,
    backend: str = 'readable',
    no_debug: bool = False,
    inspect: bool = False,
    library_names: Sequence[str] = (),
    single_file: bool = False,
    timeout: float = 120.0,
) -> list[str]:
    """Build the module arguments used by the GUI subprocess."""
    args = ['-m', 'amx_decompiler', str(input_path)]
    if output_path:
        args.extend(('-o', str(output_path)))
    for include in include_paths:
        args.extend(('-I', str(include)))
    if compiler:
        args.extend(('--compiler', str(compiler)))
    if backend != 'readable':
        args.extend(('--backend', backend))
    if no_debug:
        args.append('--no-debug')
    if inspect:
        args.append('--inspect')
    for library in library_names:
        args.extend(('--library', library))
    if single_file:
        args.append('--single-file')
    args.extend(('--timeout', str(timeout)))
    return args


class RecoveryGUI:
    """Small, dependency-free desktop front end around the CLI."""

    _STAGES = (
        ('Loading AMX:', 10),
        ('Scanning include trees...', 22),
        ('Loading debug metadata...', 32),
        ('Analyzing instructions and functions...', 52),
        ('Writing disassembly:', 62),
        ('Preparing include and library recovery...', 70),
        ('Emitting ', 82),
        ('Compiling recovered Pawn for validation...', 92),
        ('Compilation:', 96),
        ('Report:', 100),
    )

    def __init__(self, root, initial_input: Path | None = None, initial_output: Path | None = None):
        self.root = root
        self.root.title('DeAMX Recovery')
        self.root.geometry('920x700')
        self.root.minsize(760, 560)
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.process: subprocess.Popen[str] | None = None
        self.reader_thread: threading.Thread | None = None
        self.cancel_requested = False
        self.last_output: Path | None = None

        self.input_var = tk.StringVar(value=str(initial_input) if initial_input else '')
        self.output_var = tk.StringVar(value=str(initial_output) if initial_output else '')
        self.compiler_var = tk.StringVar()
        self.backend_var = tk.StringVar(value='readable')
        self.library_var = tk.StringVar()
        self.timeout_var = tk.StringVar(value='120')
        self.no_debug_var = tk.BooleanVar(value=False)
        self.inspect_var = tk.BooleanVar(value=False)
        self.single_file_var = tk.BooleanVar(value=False)
        self.progress_var = tk.DoubleVar(value=0)
        self.status_var = tk.StringVar(value='Ready')
        self.include_list: tk.Listbox
        self.include_paths: list[Path] = []

        self._configure_style()
        self._build_widgets()
        self.root.protocol('WM_DELETE_WINDOW', self._on_close)
        self.root.after(100, self._poll_events)

    def _configure_style(self):
        style = ttk.Style(self.root)
        if 'clam' in style.theme_names():
            style.theme_use('clam')
        style.configure('Title.TLabel', font=('Segoe UI', 16, 'bold'))
        style.configure('Status.TLabel', foreground='#4b5563')
        style.configure('TButton', padding=(10, 5))

    def _build_widgets(self):
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(2, weight=1)

        header = ttk.Frame(self.root, padding=(18, 16, 18, 8))
        header.grid(row=0, column=0, sticky='ew')
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text='DeAMX Recovery', style='Title.TLabel').grid(row=0, column=0, sticky='w')
        ttk.Label(header, textvariable=self.status_var, style='Status.TLabel').grid(row=0, column=1, sticky='e')

        paths = ttk.LabelFrame(self.root, text='Files', padding=10)
        paths.grid(row=1, column=0, padx=18, pady=(0, 10), sticky='ew')
        paths.columnconfigure(1, weight=1)
        self.input_entry = ttk.Entry(paths, textvariable=self.input_var)
        self.input_entry.grid(row=0, column=1, padx=(8, 8), sticky='ew')
        ttk.Label(paths, text='Input AMX').grid(row=0, column=0, sticky='w')
        ttk.Button(paths, text='Browse...', command=self._choose_input).grid(row=0, column=2, sticky='e')
        ttk.Label(paths, text='Output Pawn').grid(row=1, column=0, pady=(8, 0), sticky='w')
        ttk.Entry(paths, textvariable=self.output_var).grid(row=1, column=1, padx=(8, 8), pady=(8, 0), sticky='ew')
        ttk.Button(paths, text='Save as...', command=self._choose_output).grid(row=1, column=2, pady=(8, 0), sticky='e')

        content = ttk.Frame(self.root, padding=(18, 0, 18, 0))
        content.grid(row=2, column=0, sticky='nsew')
        content.columnconfigure(0, weight=1)
        content.columnconfigure(1, weight=1)
        content.rowconfigure(1, weight=1)

        includes = ttk.LabelFrame(content, text='Include directories', padding=10)
        includes.grid(row=0, column=0, padx=(0, 8), sticky='new')
        includes.columnconfigure(0, weight=1)
        self.include_list = tk.Listbox(includes, height=4, exportselection=False)
        self.include_list.grid(row=0, column=0, rowspan=2, sticky='ew')
        include_scroll = ttk.Scrollbar(includes, orient='vertical', command=self.include_list.yview)
        include_scroll.grid(row=0, column=1, rowspan=2, sticky='ns')
        self.include_list.configure(yscrollcommand=include_scroll.set)
        include_buttons = ttk.Frame(includes)
        include_buttons.grid(row=0, column=2, padx=(8, 0), sticky='n')
        ttk.Button(include_buttons, text='Add...', command=self._choose_include).pack(fill='x')
        ttk.Button(include_buttons, text='Remove', command=self._remove_include).pack(fill='x', pady=(6, 0))

        options = ttk.LabelFrame(content, text='Options', padding=10)
        options.grid(row=0, column=1, padx=(8, 0), sticky='new')
        options.columnconfigure(1, weight=1)
        ttk.Label(options, text='Backend').grid(row=0, column=0, sticky='w')
        ttk.Combobox(options, textvariable=self.backend_var, state='readonly', values=('readable', 'explicit'), width=14).grid(row=0, column=1, padx=(8, 0), sticky='w')
        ttk.Label(options, text='Libraries').grid(row=1, column=0, pady=(8, 0), sticky='w')
        ttk.Entry(options, textvariable=self.library_var).grid(row=1, column=1, padx=(8, 0), pady=(8, 0), sticky='ew')
        ttk.Label(options, text='Timeout (s)').grid(row=2, column=0, pady=(8, 0), sticky='w')
        ttk.Entry(options, textvariable=self.timeout_var, width=14).grid(row=2, column=1, padx=(8, 0), pady=(8, 0), sticky='w')
        ttk.Checkbutton(options, text='Ignore debug symbols', variable=self.no_debug_var).grid(row=3, column=0, columnspan=2, pady=(8, 0), sticky='w')
        ttk.Checkbutton(options, text='Inspect only', variable=self.inspect_var).grid(row=4, column=0, columnspan=2, sticky='w')
        ttk.Checkbutton(options, text='Single-file output', variable=self.single_file_var).grid(row=5, column=0, columnspan=2, sticky='w')

        compiler = ttk.LabelFrame(content, text='Compiler validation (optional)', padding=10)
        compiler.grid(row=1, column=0, columnspan=2, pady=(10, 0), sticky='new')
        compiler.columnconfigure(1, weight=1)
        ttk.Label(compiler, text='Pawn compiler').grid(row=0, column=0, sticky='w')
        ttk.Entry(compiler, textvariable=self.compiler_var).grid(row=0, column=1, padx=(8, 8), sticky='ew')
        ttk.Button(compiler, text='Browse...', command=self._choose_compiler).grid(row=0, column=2, sticky='e')

        log_frame = ttk.LabelFrame(content, text='Progress log', padding=8)
        log_frame.grid(row=2, column=0, columnspan=2, pady=(10, 0), sticky='nsew')
        content.rowconfigure(2, weight=1)
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        self.log = ScrolledText(log_frame, height=12, wrap='word', state='disabled', font=('Consolas', 9))
        self.log.grid(row=0, column=0, sticky='nsew')

        footer = ttk.Frame(self.root, padding=(18, 10, 18, 16))
        footer.grid(row=3, column=0, sticky='ew')
        footer.columnconfigure(0, weight=1)
        self.progress = ttk.Progressbar(footer, variable=self.progress_var, maximum=100, mode='determinate')
        self.progress.grid(row=0, column=0, padx=(0, 10), sticky='ew')
        self.start_button = ttk.Button(footer, text='Start recovery', command=self._start)
        self.start_button.grid(row=0, column=1, padx=(0, 6))
        self.cancel_button = ttk.Button(footer, text='Cancel', command=self._cancel, state='disabled')
        self.cancel_button.grid(row=0, column=2, padx=(0, 6))
        self.open_button = ttk.Button(footer, text='Open output folder', command=self._open_output, state='disabled')
        self.open_button.grid(row=0, column=3)

    def _choose_input(self):
        path = filedialog.askopenfilename(title='Select AMX input', filetypes=[('AMX binaries', '*.amx'), ('All files', '*.*')])
        if path:
            self.input_var.set(path)
            if not self.output_var.get().strip():
                self.output_var.set(str(Path(path).with_suffix('.recovered.pwn')))

    def _choose_output(self):
        path = filedialog.asksaveasfilename(title='Choose Pawn output', defaultextension='.pwn', filetypes=[('Pawn source', '*.pwn'), ('All files', '*.*')])
        if path:
            self.output_var.set(path)

    def _choose_include(self):
        path = filedialog.askdirectory(title='Select include directory')
        if path and Path(path) not in self.include_paths:
            self.include_paths.append(Path(path))
            self.include_list.insert('end', path)

    def _remove_include(self):
        selected = list(self.include_list.curselection())
        for index in reversed(selected):
            self.include_list.delete(index)
            del self.include_paths[index]

    def _choose_compiler(self):
        path = filedialog.askopenfilename(title='Select Pawn compiler', filetypes=[('Executables', '*.exe'), ('All files', '*.*')])
        if path:
            self.compiler_var.set(path)

    def _start(self):
        if self.process and self.process.poll() is None:
            return
        input_path = Path(self.input_var.get().strip()).expanduser()
        if not input_path.is_file():
            messagebox.showerror('Input required', 'Select an existing AMX input file.')
            return
        output_text = self.output_var.get().strip()
        output_path = Path(output_text).expanduser() if output_text else None
        compiler_text = self.compiler_var.get().strip()
        try:
            timeout = float(self.timeout_var.get().strip())
            if not math.isfinite(timeout) or timeout <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror('Invalid timeout', 'Timeout must be a finite positive number of seconds.')
            return
        libraries = [item.strip() for item in self.library_var.get().split(',') if item.strip()]
        cli_args = build_cli_args(
            input_path,
            output_path,
            self.include_paths,
            Path(compiler_text).expanduser() if compiler_text else None,
            self.backend_var.get(),
            self.no_debug_var.get(),
            self.inspect_var.get(),
            libraries,
            self.single_file_var.get(),
            timeout,
        )
        command = [sys.executable, *cli_args]
        self._append_log('$ ' + subprocess.list2cmdline(command))
        self.progress_var.set(3)
        self.status_var.set('Running')
        self.cancel_requested = False
        self.last_output = output_path or input_path.with_suffix('.recovered.pwn')
        self.start_button.configure(state='disabled')
        self.cancel_button.configure(state='normal')
        self.open_button.configure(state='disabled')
        creationflags = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
        try:
            self.process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors='replace',
                bufsize=1,
                creationflags=creationflags,
            )
        except OSError as error:
            self.process = None
            self.start_button.configure(state='normal')
            self.cancel_button.configure(state='disabled')
            self.status_var.set('Failed to start')
            self._append_log(f'Failed to start: {error}')
            return
        self.reader_thread = threading.Thread(target=self._read_process, args=(self.process,), daemon=True)
        self.reader_thread.start()

    def _read_process(self, process: subprocess.Popen[str]):
        assert process.stdout is not None
        try:
            for line in process.stdout:
                self.events.put(('output', line.rstrip()))
        except OSError as error:
            self.events.put(('output', f'Could not read recovery output: {error}'))
        finally:
            process.stdout.close()
            self.events.put(('done', process.wait()))

    def _poll_events(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == 'output':
                    self._handle_output(str(value))
                elif kind == 'done':
                    self._handle_done(int(value))
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    def _handle_output(self, line: str):
        self._append_log(line)
        for prefix, value in self._STAGES:
            if line.startswith(prefix):
                self.progress_var.set(value)
                self.status_var.set(prefix.rstrip(': .'))
                break

    def _handle_done(self, returncode: int):
        self.process = None
        self.start_button.configure(state='normal')
        self.cancel_button.configure(state='disabled')
        if self.cancel_requested:
            self.status_var.set('Cancelled')
            self._append_log('Process cancelled.')
        elif returncode == 0:
            self.progress_var.set(100)
            self.status_var.set('Completed')
            self.open_button.configure(state='normal')
            self._append_log('Recovery completed successfully.')
        else:
            self.status_var.set(f'Failed (exit code {returncode})')
            self._append_log(f'Recovery failed with exit code {returncode}.')

    def _cancel(self):
        if self.process and self.process.poll() is None:
            self.cancel_requested = True
            self.status_var.set('Cancelling')
            self._append_log('Cancelling process...')
            self.process.terminate()
            self.cancel_button.configure(state='disabled')

    def _open_output(self):
        if not self.last_output:
            return
        folder = self.last_output.expanduser().resolve().parent
        try:
            if os.name == 'nt':
                os.startfile(str(folder))
            elif sys.platform == 'darwin':
                subprocess.Popen(['open', str(folder)])
            else:
                subprocess.Popen(['xdg-open', str(folder)])
        except OSError as error:
            self._append_log(f'Could not open output folder: {error}')

    def _append_log(self, line: str):
        stamp = time.strftime('%H:%M:%S')
        self.log.configure(state='normal')
        self.log.insert('end', f'[{stamp}] {line}\n')
        self.log.see('end')
        self.log.configure(state='disabled')

    def _on_close(self):
        if self.process and self.process.poll() is None:
            if not messagebox.askyesno('Recovery running', 'Stop the active recovery and close the window?'):
                return
            self.process.terminate()
        self.root.destroy()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Open the DeAMX recovery desktop interface.')
    parser.add_argument('--input', type=Path, help='preselect an AMX input file')
    parser.add_argument('--output', type=Path, help='preselect a Pawn output file')
    args = parser.parse_args(argv)
    if tk is None:
        print('DeAMX GUI requires a Python installation with Tkinter.', file=sys.stderr)
        return 1
    root = tk.Tk()
    RecoveryGUI(root, args.input, args.output)
    root.mainloop()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
