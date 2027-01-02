"""Checks a 32-bit DLL of Windows in IDA after loading it with fastload, and rebasing with a 64-bit one too.

Needs IDA 9 or newer.

    cargo build --release
    copy target\\release\\fastload.exe ida
    python tests/ida_x86.py "C:\\Program Files\\IDA Professional 9.3"
"""
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(ida):
    os.environ['IDADIR'], os.environ['IDAUSR'] = ida, os.path.join(ROOT, 'ida')
    sys.path[:0] = [os.path.join(ida, 'idalib', 'python'), os.path.join(ROOT, 'ida', 'plugins')]
    sys.dont_write_bytecode = True
    import idapro

    folder = os.path.join(ROOT, 'target', 'ida_x86')
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    path = shutil.copy(os.path.join(os.environ['SystemRoot'], 'SysWOW64', 'userenv.dll'), folder)
    assert idapro.open_database(path, False) == 0
    import fastload_plugin
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_ida
    import ida_loader
    import ida_nalt
    import ida_range
    import ida_segment
    import ida_tryblks
    import idautils
    import idc

    for _ in fastload_plugin.open_results().work():  # without a window, the timer that does this never fires
        pass
    assert fastload_plugin.FORMATS[ida_loader.get_file_type_name()] == 32
    assert ida_ida.inf_is_32bit_exactly() and all(ida_segment.getseg(s).bitness == 1 for s in idautils.Segments())

    functions = list(idautils.Functions())
    assert len(functions) > 500, len(functions)
    for _, _, ea, name in idautils.Entries():
        assert not ida_bytes.is_code(ida_bytes.get_flags(ea)) or ida_funcs.get_func(ea).start_ea == ea, name
    text = ida_segment.get_segm_by_name('.text')
    outside = [ea for ea in idautils.Heads(text.start_ea, text.end_ea) if idc.is_code(idc.get_full_flags(ea)) and not ida_funcs.get_func(ea)]
    assert not outside, [hex(ea) for ea in outside[:9]]

    # The stack pointer is back where it was at the end of nearly every function.
    returns = [ea for f in functions for ea in idautils.FuncItems(f) if idc.print_insn_mnem(ea) == 'retn']
    unbalanced = [ea for ea in returns if idc.get_spd(ea)]
    assert len(unbalanced) * 20 < len(returns), (len(unbalanced), len(returns))

    slots = []
    for i in range(ida_nalt.get_import_module_qty()):
        ida_nalt.enum_import_names(i, lambda ea, name, ordinal: slots.append(ea) or True)
    assert len(slots) > 100 and all(ida_bytes.get_item_size(ea) == 4 for ea in slots), len(slots)
    assert sum(any(idautils.XrefsTo(ea)) for ea in slots) * 10 > len(slots) * 9

    blocks = ida_tryblks.tryblks_t()
    assert ida_tryblks.get_tryblks(blocks, ida_range.range_t(ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea())) > 50

    check_rebase()
    idapro.close_database(False)

    path = shutil.copy(os.path.join(os.environ['SystemRoot'], 'System32', 'userenv.dll'), os.path.join(folder, 'x64.dll'))
    assert idapro.open_database(path, False) == 0
    results = fastload_plugin.open_results()
    early = []
    if ida_hexrays.init_hexrays_plugin():  # what the decompiler makes of unfinished functions must not stay
        early = [i for i in range(100) if results.start[i] == results.root[i] and results.stub(i)]
        for i in early:
            ida_hexrays.decompile(results.base + results.start[i])
    for _ in results.work():
        pass
    found = [ida_hexrays.decompile(results.base + results.start[i], None, ida_hexrays.DECOMP_NO_CACHE) for i in early]
    void = [f for f in found if f and f.type.get_rettype().is_void()]
    assert len(void) * 2 <= len(found), (len(void), len(found))
    check_rebase()
    idapro.close_database(False)
    print('ok')


def check_rebase():
    """After a rebase, everything is at its new address, and pointers in data and code point there."""
    import fastload_plugin
    import ida_bytes
    import ida_ida
    import ida_nalt
    import ida_segment
    import idautils

    read = ida_bytes.get_qword if ida_ida.inf_is_64bit() else ida_bytes.get_dword
    base, delta, functions = ida_nalt.get_imagebase(), 0x10000000, list(idautils.Functions())
    references = [(x.frm, x.to) for ea in functions for x in idautils.XrefsTo(ea)]
    pointers = [(a, b) for a, b in references if read(a) == b]
    assert len(pointers) > 50, len(pointers)
    hits = fastload_plugin.open_results().find('import', 'Reg')
    assert ida_segment.rebase_program(delta, ida_segment.MSF_FIXONCE) == ida_segment.MOVE_SEGM_OK
    assert ida_nalt.get_imagebase() == base + delta
    assert list(idautils.Functions()) == [ea + delta for ea in functions]
    assert [(x.frm, x.to) for ea in functions for x in idautils.XrefsTo(ea + delta)] == [(a + delta, b + delta) for a, b in references]
    assert all(read(a + delta) == b + delta for a, b in pointers)
    assert hits and fastload_plugin.open_results().find('import', 'Reg') == [(ea + delta, used) for ea, used in hits]


if __name__ == '__main__':
    main(sys.argv[1])
