#!/usr/bin/env python3

"""Exercise the installed RetDec plugin on a small native executable."""

import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    with tempfile.TemporaryDirectory(prefix='r2retdec-smoke-') as tmp:
        work = Path(tmp)
        source = work / 'fixture.c'
        binary = work / ('fixture with spaces.exe' if os.name == 'nt' else 'fixture with spaces')
        source.write_text('''
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif
EXPORT int retdec_data[3] = {1, 2, 3};
EXPORT int retdec_probe(int value) { return value * 3 + 7; }
EXPORT int retdec_graph(int value) {
    if (value > 3) { return retdec_probe(value); }
    return value - 2;
}
EXPORT const char *retdec_string(void) { return "RetDec literal annotation"; }
int main(void) {
#if defined(__aarch64__) && !defined(_WIN32)
    __asm__ volatile ("movi v0.2d, #0" ::: "v0");
#endif
    return retdec_graph(5) + retdec_string()[0];
}
''', encoding='utf-8')
        if os.name == 'nt':
            compiler = ['cl', '/nologo', '/Od', f'/Fe:{binary}', str(source)]
        else:
            compiler = ['cc', '-O0', str(source), '-o', str(binary)]
        subprocess.run(compiler, cwd=work, check=True)
        env = dict(os.environ, DEC_SAVE_DIR=tmp)

        def run(*commands, path=binary):
            args = [os.getenv('R2', 'r2'), '-N', '-q', '-e', 'scr.color=0']
            for command in commands:
                args.extend(['-c', command])
            return subprocess.check_output([*args, str(path)], env=env, text=True)

        assert 'Native RetDec' in run('pdz?')
        assert 'Analyze and import all functions' in run('pdza?')
        assert f'DEC_SAVE_DIR = {tmp}' in run('pdze')
        functions = json.loads(run('aaa;aflj'))
        probe = next(function for function in functions if function['name'].endswith('retdec_probe'))
        seek = f"aaa;s {probe['name']}"
        output = json.loads(run(seek, 'pdzj'))
        assert 'return' in output['code'], output
        assert any(item['type'] == 'offset' for item in output['annotations']), output
        assert any(item['type'] == 'function_name' and item['name'].endswith('retdec_probe')
                   for item in output['annotations']), output
        variables = json.loads(run(seek, 'afvj'))
        argument = variables['reg'][0]['name']
        renamed = json.loads(run(seek, f'afvn input_value {argument}', 'pdzj'))
        assert 'input_value' in renamed['code'], renamed
        assert any(item['type'] == 'function_parameter' and item['name'] == 'input_value'
                   for item in renamed['annotations']), renamed
        compact = json.loads(run(seek, 'e retdec.header=false;e retdec.prototypes=false;'
                                 'e retdec.sections=false;e retdec.metadata=false', 'pdzj'))
        assert 'return' in compact['code'] and 'retdec_probe' in compact['code'], compact
        assert 'https://retdec.com' not in compact['code'], compact
        assert '---' not in compact['code'] and 'Detected functions' not in compact['code'], compact
        assert compact['code'].count('retdec_probe') == 1, compact
        assert all(item['end'] <= len(compact['code']) for item in compact['annotations']), compact
        assert 'return' in run(seek, 'pdz')
        assert '0x' in run(seek, 'pdzo')
        assert 'CCu base64:' in run(seek, 'pdz*')
        assert 'retdec_probe' in run(seek, 'pdza;afl')
        start = probe.get('addr', probe.get('offset'))
        end = start + probe['size']
        assert 'retdec_probe' in run(f'pdza {start:#x}-{end:#x};afl')
        assert 'retdec_probe' in run('pdzaa;afl')
        graph = next(function for function in functions if function['name'].endswith('retdec_graph'))
        graph_start = graph.get('addr', graph.get('offset'))
        blocks = json.loads(run('pdzab', f'afbj @ {graph_start:#x}'))
        assert len(blocks) > 1 and any('jump' in block and 'fail' in block for block in blocks), blocks
        data = next(symbol for symbol in json.loads(run('isj')) if symbol['name'].endswith('retdec_data'))
        run(f"aaa;s {graph['name']};CC RetDec export smoke test",
            '"td struct SmokeRecord { char tag; int values[2]; };"',
            f"avg- @ {data['vaddr']:#x}",
            f"avg struct SmokeRecord typed_data @ {data['vaddr']:#x}", 'pdzj')
        config_path = next(work.glob(f'r2retdec/*/function-{graph_start:#x}/rd_config.json'))
        config = json.loads(config_path.read_text(encoding='utf-8'))
        exported = next(function for function in config['functions'] if function['startAddr'] == f'{graph_start:#x}')
        global_data = next(global_var for global_var in config['globals']
                           if global_var['storage'].get('value') == f"{data['vaddr']:#x}")
        assert exported['comment'] == 'RetDec export smoke test', exported
        assert any(block.get('succs') for block in exported['basicBlocks']), exported
        assert any(block.get('preds') for block in exported['basicBlocks']), exported
        assert '[2 x i32]' in str(global_data['type']), global_data
        literal = next(entry for entry in json.loads(run('izj'))
                       if entry['string'] == 'RetDec literal annotation')
        string_function = next(function for function in functions if function['name'].endswith('retdec_string'))
        string_output = json.loads(run(f"aaa;s {string_function['name']}", 'pdzj'))
        assert any(item['type'] == 'constant_variable' and item['offset'] == literal['vaddr']
                   and string_output['code'][item['start']:item['end']] == '"RetDec literal annotation"'
                   for item in string_output['annotations']), string_output
        assert json.loads(run(seek, 'pdzj')) == output
        cached_output = next(work.glob(f'r2retdec/*/function-{start:#x}/rd_dec.json'))
        cached_output.write_text('{', encoding='utf-8')
        assert json.loads(run(seek, 'pdzj')) == output

        if os.name != 'nt':
            cpp = work / 'demangle.cpp'
            cpp_binary = work / 'demangle'
            cpp.write_text('''
namespace r2retdec_smoke { int combine(int value) { return value + 13; } }
int main() { return r2retdec_smoke::combine(5); }
''', encoding='utf-8')
            subprocess.run(['c++', '-O0', str(cpp), '-o', str(cpp_binary)], check=True)
            cpp_functions = json.loads(run('aaa;aflj', path=cpp_binary))
            combine = next(function for function in cpp_functions if 'combine' in function['name'])
            address = combine.get('addr', combine.get('offset'))
            cpp_output = json.loads(run(f'aaa;s {address:#x}', 'pdzj', path=cpp_binary))
            assert 'r2retdec_smoke::combine(int)' in cpp_output['code'], cpp_output['code']
            assert any(item['type'] == 'function_name' and item['offset'] == address
                       and 'combine' in item['name'] for item in cpp_output['annotations'])
        print('RetDec plugin smoke test passed')


if __name__ == '__main__':
    main()
