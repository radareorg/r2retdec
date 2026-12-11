#!/usr/bin/env python3

"""Decompile a function from a local binary using the r2retdec plugin."""

import argparse
import os
from pathlib import Path

import r2pipe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path, help='Input binary')
    parser.add_argument('-o', '--output', type=Path, help='Output file (default: FILE.c)')
    parser.add_argument('-s', '--select', help='Address inside the function to decompile')
    parser.add_argument('-p', '--project', type=Path, help='Existing radare2 project directory or file')
    parser.add_argument('-c', '--cmds', help='Additional radare2 commands to run before decompilation')
    args = parser.parse_args()

    binary = args.file.resolve()
    output = args.output.resolve() if args.output else Path(str(binary) + '.c')
    if not binary.is_file():
        parser.error(f'Input file does not exist: {binary}')
    if output == binary:
        parser.error('Output must differ from the input binary')
    if not output.parent.is_dir():
        parser.error(f'Output directory does not exist: {output.parent}')
    project = args.project.resolve() if args.project else None
    if project and project.is_dir():
        project = project / 'rc.r2'
    if project and not project.is_file():
        parser.error(f'Project file does not exist: {project}')

    os.environ['DEC_SAVE_DIR'] = str(output.parent)
    r2 = r2pipe.open(str(binary), flags=['-e', 'scr.color=0'])
    try:
        if project:
            r2.cmd(f'"P {project}"')
        else:
            r2.cmd('aaa')
        if args.cmds:
            r2.cmd(args.cmds)
        if args.select:
            r2.cmd(f's {args.select}')
        result = r2.cmdj('pdzj')
    finally:
        r2.quit()

    if not isinstance(result, dict) or not result.get('code'):
        parser.exit(1, 'RetDec produced no code. Check that the plugin is loaded and the address is in an analyzed function.\n')
    try:
        output.write_text(result['code'], encoding='utf-8')
    except OSError as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
