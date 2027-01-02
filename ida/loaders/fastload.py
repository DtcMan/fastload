"""IDA loader: maps an x64 or x86 PE file and runs the fastload analyzer on it. The plugin then creates the functions."""
import os
import struct
import subprocess

import ida_auto
import ida_bytes
import ida_entry
import ida_ida
import ida_idaapi
import ida_idp
import ida_loader
import ida_nalt
import ida_name
import ida_netnode
import ida_segment
import ida_segregs
import ida_typeinf
import idc

FORMATS = {64: 'Fastload x64 PE', 32: 'Fastload x86 PE'}  # the plugin looks for these names
# fastload.exe lives next to the "loaders" and "plugins" folders.
EXE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fastload.exe')

EXECUTE, READ, WRITE = 0x20000000, 0x40000000, 0x80000000  # section characteristics
IMPORT_TABLE, LOAD_CONFIG, RELOCATIONS = 12, 10, 5  # data directories


def read_header(li):
    """(64 or 32 bits, image base, entry point, sections, data directories), or None if this is not an x64 or x86 PE file."""
    li.seek(0)
    d = li.read(4096) or b''  # None on error before IDA 9.0
    try:
        pe, = struct.unpack_from('<I', d, 60)
        machine, magic = struct.unpack_from('<H18xH', d, pe + 4)
        bits = {(0x8664, 0x20B): 64, (0x14C, 0x10B): 32}.get((machine, magic))
        if d[:2] != b'MZ' or d[pe:pe + 4] != b'PE\0\0' or not bits:
            return None
        count, = struct.unpack_from('<H', d, pe + 6)
        optional_size, = struct.unpack_from('<H', d, pe + 20)
        entry, = struct.unpack_from('<I', d, pe + 40)
        base, = struct.unpack_from('<Q', d, pe + 48) if bits == 64 else struct.unpack_from('<I', d, pe + 52)
        sections = []
        for i in range(count):
            s = pe + 24 + optional_size + 40 * i
            vsize, va, raw_size, raw = struct.unpack_from('<4I', d, s + 8)
            flags, = struct.unpack_from('<I', d, s + 36)
            name = d[s:s + 8].rstrip(b'\0').decode('latin1') or f'seg{i:03}'
            sections.append((name, va, vsize, raw_size, raw, flags))
        dirs_at = pe + (136 if bits == 64 else 120)
        dir_count, = struct.unpack_from('<I', d, dirs_at - 4)
        dirs = [struct.unpack_from('<II', d, dirs_at + 8 * i) for i in range(min(dir_count, 16))]
    except struct.error:  # truncated
        return None
    return bits, base, entry, sections, dirs + [(0, 0)] * (16 - len(dirs))


def is_compressed(filename):
    """IDA 9.5 unpacks zstd files by itself, but fastload.exe reads the file on disk."""
    try:
        with open(filename, 'rb') as f:
            return f.read(4) == b'\x28\xb5\x2f\xfd'
    except OSError:
        return False


def accept_file(li, filename):
    header = read_header(li)
    # Before IDA 9.0, ida.exe has 32-bit addresses and leaves x64 files to ida64.exe.
    if not header or header[0] == 64 and ida_idaapi.BADADDR == 0xFFFFFFFF or is_compressed(filename):
        return 0
    return {'format': FORMATS[header[0]], 'processor': 'metapc', 'options': 1 | ida_loader.ACCEPT_FIRST}


def add_segment(bits, name, start, end, flags, selector, imports=False):
    s = ida_segment.segment_t()
    s.start_ea, s.end_ea = start, end
    s.bitness = 2 if bits == 64 else 1
    s.align, s.comb, s.sel = ida_segment.saRelPara, ida_segment.scPub, selector
    s.perm = (1 if flags & EXECUTE else 0) | (2 if flags & WRITE else 0) | (4 if flags & READ else 0)
    kind = 'XTRN' if imports else 'CODE' if flags & EXECUTE else 'DATA'
    ida_segment.add_segm_ex(s, name, kind, ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_NOAA | ida_segment.ADDSEG_QUIET)


def add_segments(li, bits, base, sections, dirs):
    code, constants, data = (ida_segment.allocate_selector(0) for _ in range(3))
    imports, imports_end = dirs[IMPORT_TABLE][0], sum(dirs[IMPORT_TABLE])
    for name, va, vsize, raw_size, raw, flags in sections:
        end = va + max(vsize, raw_size)
        parts = [(name, va, end, False)]
        if va <= imports < imports_end <= end:  # the import table is a segment of its own
            parts = [(name, va, imports, False), ('.idata', imports, imports_end, True), (name, imports_end, end, False)]
        for n, a, b, is_imports in parts:
            if a < b:
                selector = code if flags & EXECUTE else data if flags & WRITE else constants
                add_segment(bits, n, base + a, base + b, flags, selector, is_imports)
        if raw_size:
            li.file2base(raw, base + va, base + va + raw_size, 1)
    ida_segregs.set_default_dataseg(data)


def add_types(bits, results):
    """The same environment as IDA's own PE loader: Visual C++ and the Windows API types."""
    ida_ida.inf_set_filetype(idc.FT_PE)
    ida_typeinf.set_compiler_id(idc.COMP_MS)
    if bits == 32:
        ida_ida.inf_set_cc_cm(ida_ida.inf_get_cc_cm() & ~ida_typeinf.CM_CC_MASK | ida_typeinf.CM_CC_STDCALL)
    suffix = '64' if bits == 64 else ''
    ida_typeinf.add_til(f'mssdk{suffix}_win7', ida_typeinf.ADDTIL_DEFAULT)
    with open(os.path.join(results, 'imports.tsv'), encoding='utf-8') as f:
        if any(line.split('\t')[1].lower() == 'ntdll.dll' for line in f):
            ida_typeinf.add_til(f'ntapi{suffix}_win7', ida_typeinf.ADDTIL_DEFAULT)


def name_security_variables(bits, config):
    """Stack cookie and Control Flow Guard pointers, from the load configuration directory at `config`."""
    size = bits // 8
    for offset, name, declaration in (
        (88 if bits == 64 else 60, '__security_cookie', 'uintptr_t __security_cookie;'),
        (112 if bits == 64 else 72, '__guard_check_icall_fptr', None),
        (120 if bits == 64 else 76, '__guard_dispatch_icall_fptr', None),
    ):
        if ida_bytes.get_dword(config) < offset + size:
            continue
        ea = ida_bytes.get_qword(config + offset) if bits == 64 else ida_bytes.get_dword(config + offset)
        if ea and ida_segment.getseg(ea):
            ida_bytes.create_data(ea, ida_bytes.FF_QWORD if bits == 64 else ida_bytes.FF_DWORD, size, ida_idaapi.BADADDR)
            ida_name.set_name(ea, name if bits == 64 else '_' + name, ida_name.SN_NOWARN)  # x86 names have one more
            if declaration:
                ida_typeinf.apply_cdecl(None, ea, declaration)


def note_header(li, results, bits, base, dirs):
    """What IDA's own PE loader leaves in the database for other parts of IDA. See pe.h in the SDK.

    The header leads to the exception table, which IDA uses for the size of stack frames.
    The image base and the ID of the right PDB are for the PDB plugin.
    """
    node = ida_netnode.netnode('$ PE header', 0, True)
    li.seek(60)
    li.seek(struct.unpack('<I', li.read(4))[0])
    if bits == 64:  # in the layout of a 32-bit header: the four stack and heap sizes are cut to 32 bits
        d = li.read(136)
        sizes = [size & 0xFFFFFFFF for size in struct.unpack_from('<4Q', d, 96)]
        d = d[:96] + struct.pack('<4I', *sizes) + d[128:]
    else:
        d = li.read(120)
    node.set(d + b''.join(struct.pack('<II', *entry) for entry in dirs))
    node.altset(ida_netnode.BADNODE - 1, base)  # PE_ALT_IMAGEBASE
    with open(os.path.join(results, 'pdb.tsv'), encoding='utf-8') as f:
        for line in f:
            record, name, _ = line.rstrip('\n').split('\t')
            node.setblob(bytes.fromhex(record), 0, 's')  # RSDS_TAG
            node.supset(ida_netnode.BADNODE - 8, name)  # PE_SUPSTR_PDBNM


def move_segm(frm, to, sz, fileformatname):
    """IDA calls this when it has moved the segments. On 0, it stops there and leaves the database unusable.

    For a rebase, `frm` is BADADDR and `to` the distance. The image base is still the old one, IDA sets it afterwards.
    """
    if frm & ida_idaapi.BADADDR != ida_idaapi.BADADDR:  # it arrives as -1
        print('[fastload] pointers are only corrected when the whole program is rebased')
        return 1
    node = ida_netnode.netnode('$ PE header', 0, True)
    base = ida_nalt.get_imagebase() + to & ida_idaapi.BADADDR
    node.altset(ida_netnode.BADNODE - 1, base)
    header = node.valobj() or bytes(256)  # fastload 0.1.5 and older did not write it
    table = ida_bytes.get_bytes(base + struct.unpack_from('<I', header, 120 + 8 * RELOCATIONS)[0],
                                struct.unpack_from('<I', header, 124 + 8 * RELOCATIONS)[0]) or b''
    at = 0
    while at + 8 <= len(table):
        page, size = struct.unpack_from('<II', table, at)
        if size < 8:
            break
        for i in range(at + 8, min(at + size, len(table)) - 1, 2):
            entry, = struct.unpack_from('<H', table, i)
            ea = base + page + (entry & 0xFFF)
            if entry >> 12 == 10 and ida_bytes.is_loaded(ea):  # IMAGE_REL_BASED_DIR64
                ida_bytes.put_qword(ea, ida_bytes.get_qword(ea) + to & 0xFFFFFFFFFFFFFFFF)
            elif entry >> 12 == 3 and ida_bytes.is_loaded(ea):  # IMAGE_REL_BASED_HIGHLOW
                ida_bytes.put_dword(ea, ida_bytes.get_dword(ea) + to & 0xFFFFFFFF)
        at += size
    return 1


def load_file(li, neflags, fmt):
    bits, base, entry, sections, dirs = read_header(li)
    path = ida_nalt.get_input_file_path()
    results = path + '.fastload'
    try:
        r = subprocess.run([EXE, path, results], capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
    except OSError as e:
        print(f'[fastload] cannot run {EXE}: {e}')
        return 0
    print(r.stdout or r.stderr)
    if r.returncode:
        return 0

    ida_idp.set_processor_type('metapc', ida_idp.SETPROC_LOADER)
    ida_ida.inf_set_32bit(True)
    ida_ida.inf_set_64bit(bits == 64)  # IDA 9 starts with True
    ida_nalt.set_imagebase(base)
    ida_auto.enable_auto(False)
    add_types(bits, results)
    with open(os.path.join(results, 'layout.txt')) as f:
        if f.read() == 'memory':  # a raw memory dump: every section is at its address, not at its file offset
            sections = [(name, va, vsize, max(0, min(max(vsize, raw_size), li.size() - va)), va, flags)
                        for name, va, vsize, raw_size, _, flags in sections]
    add_segments(li, bits, base, sections, dirs)
    note_header(li, results, bits, base, dirs)
    if dirs[LOAD_CONFIG][0]:
        name_security_variables(bits, base + dirs[LOAD_CONFIG][0])
    if entry:
        ida_entry.add_entry(base + entry, base + entry, 'start', False)
    return 1
