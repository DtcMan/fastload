"""Checks names from a PDB file, stack frames, try blocks and search in IDA, with fastload.exe itself as the program. Needs IDA 9 or newer.

    cargo build --release
    copy target\\release\\fastload.exe ida
    python tests/ida_pdb.py "C:\\Program Files\\IDA Professional 9.3"
"""
import os
import shutil
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(ida):
    os.environ['IDADIR'], os.environ['IDAUSR'] = ida, os.path.join(ROOT, 'ida')
    sys.path[:0] = [os.path.join(ida, 'idalib', 'python'), os.path.join(ROOT, 'ida', 'plugins')]
    sys.dont_write_bytecode = True
    import idapro

    folder = os.path.join(ROOT, 'target', 'ida pdb')
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    release = os.path.join(ROOT, 'target', 'release')
    path = shutil.copy(os.path.join(release, 'fastload.exe'), os.path.join(folder, 'app.exe'))
    shutil.copy(os.path.join(release, 'fastload.pdb'), folder)
    # The same program, but built with another PDB: it must not get these names.
    with open(path, 'rb') as f:
        data = f.read()
    other = os.path.join(folder, 'other.exe')
    at = data.rindex(b'RSDS', 0, data.rindex(b'fastload.pdb')) + 4
    with open(other, 'wb') as f:
        f.write(data[:at] + bytes(16) + data[at + 16:])

    assert idapro.open_database(path, False) == 0
    import fastload_plugin
    import ida_bytes
    import ida_funcs
    import ida_ida
    import ida_name
    import ida_range
    import ida_segment
    import ida_tryblks
    import idautils

    def finish(steps=None):  # without a window, the timer that does the background work never fires
        for i, _ in enumerate(fastload_plugin.open_results().work()):
            if i == steps:
                return

    def named():
        return {ea: name for ea in idautils.Functions() if 'fastload::' in (name := ida_name.get_name(ea))}

    results = fastload_plugin.open_results()
    assert os.path.samefile(results.pdb, os.path.join(folder, 'fastload.pdb'))
    finish(len(results.start) + 1000)  # functions, PDB and some strings
    names = named()
    assert len(names) > 20, names
    for s, r in zip(results.start, results.root):  # the PDB does not cost any function, except stubs that IDA knows by name
        ea = results.base + s
        assert s != r or ida_funcs.get_func(ea) or ida_name.get_name(ea).startswith('_guard_'), hex(ea)

    # Search for uses of a string gives the function and the string.
    hits = results.find('string', 'nothing to search')
    lines = [fastload_plugin.hits_t(results, '', hits).OnGetLine(i) for i in range(len(hits))]
    assert lines and all('fastload' in line[1] and line[3] == 'nothing to search for' for line in lines), lines

    # Closing in the middle and going on later does not load it again: names the user gave stay.
    renamed = next(iter(names))
    ida_name.set_name(renamed, 'my_name')
    idapro.close_database(True)
    assert idapro.open_database(path + '.i64', False) == 0
    finish(len(results.start) + 1000)
    assert ida_name.get_name(renamed) == 'my_name'
    assert len(named()) == len(names) - 1
    idapro.close_database(False)

    assert idapro.open_database(other, False) == 0
    results = fastload_plugin.open_results()
    assert not results.pdb
    finish(len(results.start) + 1000)
    assert not named()
    finish()
    # Try blocks are those of the exception table: at least one for every function with a handler.
    blocks = ida_tryblks.tryblks_t()
    assert ida_tryblks.get_tryblks(blocks, ida_range.range_t(ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea())) > 100
    # Stack frames have the size that the exception table gives. Only functions that just push and subtract are checked.
    table = ida_segment.get_segm_by_name('.pdata')
    checked = 0
    for entry in range(table.start_ea, table.end_ea - 11, 12):
        start, _, unwind = struct.unpack('<3I', ida_bytes.get_bytes(entry, 12))
        if not start:
            break
        flags, _, count, _ = ida_bytes.get_bytes(results.base + unwind, 4)
        codes = ida_bytes.get_bytes(results.base + unwind + 4, 2 * count)[1::2] if count else b''
        if flags & 0x20 or any(code & 15 not in (0, 2, 3) for code in codes):  # part of another function, or more complex
            continue
        size = sum({0: 8, 2: (code >> 4) * 8 + 8, 3: 0}[code & 15] for code in codes)
        f = ida_funcs.get_func(results.base + start)
        if f.start_ea != results.base + start:  # an exception handler, which IDA adds to the function it belongs to
            continue
        assert f.frsize + f.frregs == size, (hex(f.start_ea), f.frsize, f.frregs, size)
        checked += 1
    assert checked > 100, checked
    idapro.close_database(False)
    print('ok')


if __name__ == '__main__':
    main(sys.argv[1])
