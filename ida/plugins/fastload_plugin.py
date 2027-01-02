"""IDA plugin: creates functions from the fastload results, first what you look at, the rest while IDA is idle.

Also adds whole-program search and carrying names over from another build (menu Search).
"""
import ctypes
import itertools
import mmap
import os
import struct
import subprocess
import time
from bisect import bisect_left, bisect_right

import ida_auto
import ida_bytes
import ida_diskio
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_lines
import ida_loader
import ida_nalt
import ida_name
import ida_netnode
import ida_segment
import ida_typeinf
import ida_ua
import ida_xref
import idautils

FORMATS = {'Fastload x64 PE': 64, 'Fastload x86 PE': 32}  # the names the loader gives, and the size of addresses
# fastload.exe lives next to the "loaders" and "plugins" folders.
EXE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fastload.exe')

MAX_CALLERS = 2000  # created at once; the rest of a very popular address follows in the background
SLICE = 4096  # bytes given to IDA's analysis at a time
READY = ord('R')  # netnode tag: functions that are complete, by address
# netnode indexes: names were given, the PDB was loaded, try blocks were added. Index 0 is how far analyse_all() is.
NAMED, SYMBOLS, TRY_BLOCKS = 1, 2, 3
PROLOGUE = 64  # bytes at the start of a function that show IDA the size of its stack frame
PDB_WITH_DATA = 3  # tells IDA's PDB plugin to take file and image base from the database. See pdb.hpp in the SDK.
NAME_FLAGS = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
AUTO_QUEUES = [getattr(ida_auto, n) for n in dir(ida_auto) if n.startswith('AU_') and n not in ('AU_NONE', 'AU_FINAL')]
SIGNATURES = {64: ('vc64_14', 'vc64ucrt', 'vc64seh'), 32: ('vc32_14', 'vc32ucrt', 'vcseh')}


def read_column(path):
    """A file of 32-bit numbers, without loading it."""
    if not os.path.getsize(path):  # cannot be mapped
        return memoryview(b'').cast('I')
    with open(path, 'rb') as f:
        return memoryview(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)).cast('I')


def find_import_module():
    """import_module() of IDA's own library, see loader.hpp in the IDA SDK. IDAPython can only read the list."""
    # Before IDA 9.0, the library with 64-bit addresses is ida64.dll. Later versions only have ida.dll.
    names = ('ida.dll',) if ida_idaapi.BADADDR == 0xFFFFFFFF else ('ida64.dll', 'ida.dll')
    libraries = [os.path.join(ida_diskio.idadir(''), name) for name in names]
    try:
        f = ctypes.PyDLL(next(filter(os.path.exists, libraries))).import_module
    except (StopIteration, OSError, AttributeError) as e:
        print(f'[fastload] the Imports window stays empty: {e!r}')
        return lambda *args: None
    f.argtypes = ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_char_p
    f.restype = None
    return f


class Results:
    """The analyzer's output, and creating things in the database from it.

    Addresses named `rva` are relative to the image base. Only these are kept over a `yield`: the user can rebase the
    program at any time.
    """

    def __init__(self, folder, bits):
        self.bits = bits
        self.dir = folder
        self.insn = ida_ua.insn_t()

        def col(name):
            return read_column(os.path.join(folder, name))

        # Ranges of functions. A range whose start is not its root is a separate part of the function at `root`.
        funcs = col('funcs.bin')
        self.start, self.end, self.root = (funcs[i::3].tolist() for i in range(3))
        self.tails = {}
        for i, (s, r) in enumerate(zip(self.start, self.root)):
            if s != r:
                self.tails.setdefault(r, []).append(i)
        self.to, self.frm = col('xref_to.bin'), col('xref_from.bin')  # sorted by `to`
        self.heads = col('heads.bin')  # one bit per address: an instruction starts here
        self.strs = col('strings.bin')
        self.pdb = ''  # path of the program's PDB file, if there is one
        if os.path.exists(os.path.join(folder, 'pdb.tsv')):  # not in results of fastload 0.1.4 and older
            with open(os.path.join(folder, 'pdb.tsv'), encoding='utf-8') as f:
                self.pdb = f.read().rstrip('\n').split('\t')[-1]
        self.loading = False  # one of IDA's plugins is at work
        self.rebasing = False  # from the dialog on: functions completed right before a rebase can lose their stack frame

        # Kept in the database: how far work() is, and which functions are complete.
        self.node = ida_netnode.netnode('$ fastload progress', 0, True)
        self.here = None  # address just moved to, not visited yet
        self.done = set()  # visited functions and addresses
        self.native = []  # visited functions still waiting for IDA's own analysis
        self.soon = []  # callers left over from visits
        self.todo = self.work()
        self.pos = 0  # items of `todo` created
        self.analysed = 0  # ranges fully analysed

    @property
    def base(self):
        return ida_nalt.get_imagebase()

    def chunk(self, rva):
        """Index of the function range holding `rva`."""
        i = bisect_right(self.start, rva) - 1
        return i if i >= 0 and rva < self.end[i] else None

    def head(self, rva):
        return rva >> 5 < len(self.heads) and self.heads[rva >> 5] >> (rva & 31) & 1

    def make_insn(self, rva):
        ea = self.base + rva
        return ida_bytes.is_code(ida_bytes.get_flags(ea)) or ida_ua.create_insn(ea, self.insn) > 0

    def stub(self, i):
        """Register the function with its bounds; the body is created when it is first visited."""
        s, e = self.base + self.start[i], self.base + self.end[i]
        if ida_funcs.get_func(s):
            return True
        if self.pdb:  # it names local variables, for which the stack frame has to be right
            for a in range(self.start[i], min(self.start[i] + PROLOGUE, self.end[i])):
                if self.head(a):
                    self.make_insn(a)
        return self.make_insn(self.start[i]) and ida_funcs.add_func(s, e)

    def pointer(self, ea, target):
        width, unit = (8, ida_bytes.FF_QWORD) if self.bits == 64 else (4, ida_bytes.FF_DWORD)
        absolute = (ida_bytes.get_qword(ea) if width == 8 else ida_bytes.get_dword(ea)) == target
        head = ida_bytes.get_item_head(ea)
        if ida_bytes.get_item_size(head) > (width if absolute else 4):  # an array or struct, from the PDB or eh_parse
            ea = head
        elif absolute:
            ida_bytes.create_data(ea, unit | ida_bytes.FF_0OFF, width, ida_idaapi.BADADDR)
        else:  # image-relative, as in exception and guard tables
            ida_bytes.create_data(ea, ida_bytes.FF_DWORD, 4, ida_idaapi.BADADDR)
        # IDA only adds this itself during auto-analysis. It shows a message box if there is no item, as when others overlap.
        if ida_bytes.is_head(ida_bytes.get_flags(ea)):
            ida_xref.add_dref(ea, target, ida_xref.dr_O | ida_xref.XREF_USER)

    def pointers_to(self, rva):
        """Function pointers in data; references from code appear by themselves once that code exists."""
        for k in range(bisect_left(self.to, rva), bisect_right(self.to, rva)):
            if not self.head(self.frm[k]):
                self.pointer(self.base + self.frm[k], self.base + rva)

    def has_code_ref(self, rva):
        k = bisect_left(self.to, rva)
        return k < len(self.to) and self.to[k] == rva and bool(self.head(self.frm[k]))

    def refer(self, k):
        """Create the instruction or pointer that holds reference number `k`."""
        f = self.frm[k]
        if self.head(f):
            self.make_insn(f)
        else:
            self.pointer(self.base + f, self.base + self.to[k])

    def callers(self, rva):
        lo, end = bisect_left(self.to, rva), bisect_right(self.to, rva)
        hi = min(end, lo + MAX_CALLERS)
        for k in range(lo, hi):
            self.refer(k)
        if hi < end:
            self.soon.append(iter(range(hi, end)))

    def visit(self, ea):
        """Create the whole function at `ea`, its callees and the places that refer to it."""
        rva = ea - self.base
        if rva < 0:
            return
        i = self.chunk(rva)
        if i is None:
            if rva not in self.done:
                self.done.add(rva)
                self.callers(rva)
            return
        root = self.root[i]
        if root in self.done:
            return
        self.done.add(root)
        main = self.chunk(root)
        chunks = [main] + self.tails.get(root, [])
        if not self.node.altval(root, READY):
            for c in chunks:
                for _ in self.body(c):
                    pass
            self.stub(main)
            self.forget_placeholder(root)
            self.add_tails(root)
            self.native.append(root)
        for c in chunks:
            for a in range(self.start[c], self.end[c]):
                if self.head(a) and ida_ua.decode_insn(self.insn, self.base + a):
                    self.stub_callee(self.insn.ops[0])
        self.callers(root)

    def forget_placeholder(self, rva):
        """The stack frame dates from before the function had code: make a new one. The same goes for the type
        that the decompiler made up, which is "returns nothing" and would stay.

        Deleting and adding the function would do it too, but closes its pseudocode window and loses the user's edits.
        """
        ea = self.base + rva
        if ida_nalt.get_aflags(ea) & ida_nalt.AFL_HR_DETERMINED and not ida_nalt.is_userti(ea):  # not the user's
            ida_nalt.del_tinfo(ea)
        f = ida_funcs.get_func(ea)
        if f and not self.pdb:
            ida_frame.del_frame(f)
            if hasattr(ida_idp, '_processor_t'):  # since IDA 8.2. Before, only IDA's analysis makes one, not always right.
                ida_idp.get_ph().create_func_frame(f)

    def add_tails(self, root):
        f = ida_funcs.get_func(self.base + root)
        for c in self.tails.get(root, []) if f else []:
            ida_funcs.append_func_tail(f, self.base + self.start[c], self.base + self.end[c])

    def remove_tails(self, root):
        f = ida_funcs.get_func(self.base + root)
        for c in self.tails.get(root, []) if f else []:
            ida_funcs.remove_func_tail(f, self.base + self.start[c])

    def stub_callee(self, op):
        if op.type in (ida_ua.o_near, ida_ua.o_far):
            t = self.chunk(op.addr - self.base)
            if t is not None and self.start[t] == self.root[t]:
                self.stub(t)

    def work(self):
        """Everything to create in the background, most useful first."""
        if not self.node.altval(0):  # otherwise it was all created before the database was saved
            yield from self.create()
        if not self.node.altval(TRY_BLOCKS):
            for root in self.tails:  # try blocks can be in one part and their handlers in another
                yield self.add_tails(root)
            yield self.add_try_blocks()
            if self.bits == 64:
                yield from self.exception_table()
            self.node.altset(TRY_BLOCKS, 1)
        yield from self.analyse_all()
        if self.bits == 32 and self.node.altval(TRY_BLOCKS) == 1:
            self.end_analysis(final_pass=True)  # eh_parse left out functions that share a handler with another one
            self.node.altset(TRY_BLOCKS, 2)

    def create(self):
        """Names, functions, strings and library functions."""
        if not self.node.altval(NAMED):  # only once: the user may have renamed some since
            yield from self.names()
            self.node.altset(NAMED, 1)
        for i, (s, r) in enumerate(zip(self.start, self.root)):
            if s == r:
                yield self.stub(i)
        if self.pdb and not self.node.altval(SYMBOLS):
            yield from self.load_pdb()
        for rva, n, wide in zip(*(self.strs[i::3].tolist() for i in range(3))):
            yield ida_bytes.create_strlit(self.base + rva, n, ida_nalt.STRTYPE_C_16 if wide else ida_nalt.STRTYPE_C)
        # Functions something refers to come first, so an unused copy does not take the plain name.
        starts = [s for s, r in zip(self.start, self.root) if s == r]
        used = [self.has_code_ref(s) for s in starts]
        for want in (True, False):
            for sig in SIGNATURES[self.bits]:  # one file at a time: switching makes IDA load it again
                for s, u in zip(starts, used):
                    if u == want:
                        yield ida_funcs.apply_idasgn_to(sig, self.base + s, False)

    def load_pdb(self):
        """Names, types and local variables, by IDA's own PDB plugin."""
        self.node.altset(SYMBOLS, 1)
        node = ida_netnode.netnode('$ pdb', 0, True)
        node.altset(0, self.base)
        node.supset(0, self.pdb)
        self.loading = True
        try:
            ida_loader.load_and_run_plugin('pdb', PDB_WITH_DATA)
        finally:
            self.loading = False
        # Where an instruction had already made a single value, an array or struct only got its type, not its size.
        for rva in [ea - self.base for ea, _ in idautils.Names()]:
            ea = self.base + rva
            t = ida_typeinf.tinfo_t()
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_nalt.get_tinfo(t, ea):
                size = t.get_size()
                if size != ida_typeinf.BADSIZE and size > ida_bytes.get_item_size(ea):
                    ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size)
                    ida_typeinf.apply_tinfo(ea, t, ida_typeinf.TINFO_DEFINITE)
            yield

    def add_try_blocks(self):
        """Try blocks in the listing and C++ catch blocks in pseudocode, by IDA's own plugins eh_parse and eh34."""
        if not ida_netnode.netnode('$ PE header', 0, True).valobj():  # they read it. fastload 0.1.5 and older did not write it.
            return
        self.loading = True
        ida_kernwin.show_wait_box('HIDECANCEL\nFastload: adding try blocks')  # minutes in a program of hundreds of MB
        try:
            ida_loader.load_and_run_plugin('eh_parse', 0)
            self.end_analysis()  # eh34 (since IDA 9.0) starts at this
        finally:
            ida_kernwin.hide_wait_box()
            self.loading = False

    def end_analysis(self, final_pass=False):
        """Have IDA report the end of its analysis, which its plugins wait for.

        That is at once with nothing in its queues, which analyse_all() does not need. The final pass makes code of
        everything left, so it is only for when all functions are there.
        """
        for queue in AUTO_QUEUES:
            ida_auto.auto_unmark(ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea(), queue)
        flags = ida_ida.inf_get_af()
        if not final_pass:
            ida_ida.inf_set_af(flags & ~ida_ida.AF_FINAL)
        was = ida_auto.enable_auto(True)
        try:
            ida_auto.auto_wait()
        finally:
            ida_auto.enable_auto(was)
            ida_ida.inf_set_af(flags)

    def add_imports(self):
        """Name the imports and fill IDA's Imports window. Names the user gave are kept."""
        import_module = find_import_module()
        with open(os.path.join(self.dir, 'imports.tsv'), encoding='utf-8') as f:
            rows = [line.rstrip('\n').split('\t') for line in f]
        for module, slots in itertools.groupby(rows, lambda row: row[1]):
            node = ida_netnode.netnode()
            node.create()
            names = []
            for rva, _, *ordinal, name in slots:  # results of fastload 0.1.1 and older have no ordinal column
                ea = self.base + int(rva, 16)
                names.append((ea, name, ida_name.get_name(ea)))
                if any(ordinal):
                    node.altset(int(ordinal[0]), ea)
                else:
                    node.supset_ea(ea, name)
            # Where IDA keeps the names of functions that are imported by number, such as those of MFC.
            names_of = b'win/64' if self.bits == 64 else b'win'
            import_module(os.path.splitext(module)[0].encode(), None, node.index(), None, names_of)
            for ea, name, before in names:
                if before not in ('', name):
                    ida_name.set_name(ea, before, NAME_FLAGS)
                elif not ida_name.get_name(ea):
                    ida_name.set_name(ea, name, NAME_FLAGS)

    def names(self):
        for name in ('exports.tsv', 'rtti.tsv'):
            with open(os.path.join(self.dir, name), encoding='utf-8') as f:
                for line in f:
                    rva, n = line.rstrip('\n').split('\t')
                    yield ida_name.set_name(self.base + int(rva, 16), n, NAME_FLAGS)

    def analyse(self, start, end):
        was = ida_auto.enable_auto(True)
        try:
            ida_auto.plan_and_wait(start, end)
        finally:
            ida_auto.enable_auto(was)

    def body(self, i):
        for a in range(self.start[i], self.end[i]):
            if self.head(a):
                self.make_insn(a)
                yield

    def complete(self, i):
        """IDA stretches a function over the int3 padding behind it: restore the end and mark the padding."""
        s, e = self.base + self.start[i], self.base + self.end[i]
        f = ida_funcs.get_func(s)
        if f and f.start_ea == s and f.end_ea > e and not ida_bytes.get_bytes(e, f.end_ea - e).strip(b'\xcc'):
            ida_funcs.set_func_end(s, e)
        n = -e % 16
        if n and ida_bytes.get_bytes(e, n) == b'\xcc' * n and not ida_bytes.is_code(ida_bytes.get_flags(e)):
            ida_bytes.create_align(e, n, 0)
        self.node.altset(self.start[i], 1, READY)

    def exception_table(self):
        """IDA records which exception-table entry describes a function as a reference to it."""
        seg = ida_segment.get_segm_by_name('.pdata')
        if not seg:
            return
        for at in range(seg.start_ea - self.base, seg.end_ea - self.base - 11, 12):
            ea = self.base + at
            entry = ida_bytes.get_bytes(ea, 12)
            if not entry or entry[:4] == b'\0\0\0\0':
                return
            known = ida_bytes.get_item_size(ea) == 12  # eh_parse made it a struct
            for k, rva in enumerate(struct.unpack('<3I', entry)):
                if not known:
                    ida_bytes.create_data(ea + 4 * k, ida_bytes.FF_DWORD, 4, ida_idaapi.BADADDR)
                ida_xref.add_dref(ea if known else ea + 4 * k, self.base + rva, ida_xref.dr_O | ida_xref.XREF_USER)
            yield

    def analyse_all(self):
        """Every body, then IDA's own analysis over it, in slices small enough to keep the window responsive.

        The progress is kept in the database, so this continues after save and reopen.
        """
        for i in range(self.node.altval(0), len(self.start)):
            if i and self.start[i] == self.start[i - 1]:  # the same part, for another function that shares it
                continue
            yield from self.body(i)
            s, e = self.start[i], self.end[i]
            is_main = self.start[i] == self.root[i]
            if not self.node.altval(self.start[i], READY):
                if is_main:
                    self.stub(i)
                    self.remove_tails(self.start[i])  # with them, IDA takes up to ten times longer
                    self.forget_placeholder(self.start[i])
                for rva in range(s, e, SLICE):
                    self.analyse(self.base + rva, self.base + min(rva + SLICE, e))
                    yield
                if is_main:
                    self.add_tails(self.start[i])
            if is_main:
                self.complete(i)
                self.pointers_to(self.start[i])
            self.analysed = i + 1
            self.node.altset(0, i + 1)

    def finish_visited(self):
        """IDA's own full analysis, for visited functions only: about 10 ms each, and it does not spread."""
        while self.native:
            root = self.native.pop()
            i = self.chunk(root)
            self.analyse(self.base + root, self.base + self.end[i])
            self.complete(i)

    def fill(self, seconds):
        """Do background work for `seconds`; False once everything is created."""
        stop = time.perf_counter() + seconds
        while self.soon:
            for k in self.soon[-1]:
                self.refer(k)
                if k & 15 == 0 and time.perf_counter() > stop:
                    return True
            self.soon.pop()
        for _ in self.todo:
            self.pos += 1
            if (self.analysed or self.pos & 15 == 0) and time.perf_counter() > stop:
                return True
        return False

    def tool(self, *args):
        """Run fastload.exe; its output as rows of columns."""
        r = subprocess.run([EXE, *args], capture_output=True, text=True, encoding='utf-8', creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode:
            raise RuntimeError(r.stderr.strip())
        return [line.split('\t') for line in r.stdout.splitlines()]

    def find(self, kind, query):
        rows = self.tool('find', ida_nalt.get_input_file_path(), self.dir, kind, query)
        return [(self.base + int(row[0], 16), ''.join(row[1:])) for row in rows]

    def export_names(self):
        """Save function names given by a person or by symbols, for use in another build."""
        path = os.path.join(self.dir, 'names.tsv')
        n = 0
        with open(path, 'w', encoding='utf-8') as f:
            for ea in idautils.Functions():
                if ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
                    f.write(f'{ea - self.base:x}\t{ida_name.get_name(ea)}\n')
                    n += 1
        return n, path

    def carry_names(self, old_pe):
        """Name functions here like their match in `old_pe`. Names already given here are kept."""
        old = old_pe + '.fastload'
        with open(os.path.join(old, 'names.tsv'), encoding='utf-8') as f:
            names = dict(line.rstrip('\n').split('\t', 1) for line in f)
        n = 0
        for a, b, _ in self.tool('match', old_pe, old, ida_nalt.get_input_file_path(), self.dir):
            rva = int(b, 16)
            ea = self.base + rva
            if a in names and self.stub(self.chunk(rva)) and not ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
                n += bool(ida_name.set_name(ea, names[a], ida_name.SN_NOWARN | ida_name.SN_FORCE))
        return n, len(names)


def open_results():
    folder = ida_nalt.get_input_file_path() + '.fastload'
    bits = FORMATS.get(ida_loader.get_file_type_name())
    if bits and os.path.isdir(folder):
        return Results(folder, bits)


class decompiler_hooks_t(ida_hexrays.Hexrays_Hooks):
    """Knows when the decompiler is at work: IDA runs timers meanwhile, and changing functions then can crash it."""

    def __init__(self):
        super().__init__()
        self.last = 0

    def busy(self):
        # A failed decompilation has no last event, hence the time limit.
        return time.time() - self.last < 5

    def step(self, *args):
        self.last = time.time()
        return 0

    flowchart = microcode = preoptimized = locopt = glbopt = structural = step

    def maturity(self, cfunc, new_maturity):
        self.last = 0 if new_maturity == ida_hexrays.CMAT_FINAL else time.time()
        return 0


def refresh_pseudocode():
    """Decompile again what is on screen, now that the function is complete."""
    view = ida_hexrays.get_widget_vdui(ida_kernwin.get_current_widget())
    if view:
        view.refresh_view(True)


class visit_hooks_t(ida_kernwin.UI_Hooks):
    def __init__(self, results):
        super().__init__()
        self.results = results

    def screen_ea_changed(self, ea, prev_ea):
        # Only noted here: a pseudocode window can be in the middle of using the function that a visit recreates.
        self.results.here = ea

    def preprocess_action(self, name):
        self.results.rebasing = name == 'RebaseProgram'
        return 0

    def postprocess_action(self):
        self.results.rebasing = False


class database_hooks_t(ida_kernwin.UI_Hooks):
    def __init__(self, plugmod):
        super().__init__()
        self.plugmod = plugmod

    def ready_to_run(self):
        self.plugmod.begin()

    def database_inited(self, is_new_database, idc_script):
        self.plugmod.begin()

    def database_closed(self):
        self.plugmod.close()


class hits_t(ida_kernwin.Choose):
    def __init__(self, results, title, hits):
        columns = [['Address', 18], ['Function', 30], ['Instruction', 60]]
        if any(used for _, used in hits):
            columns.append(['Uses', 60])
        super().__init__(title, columns)
        self.results, self.hits = results, [(ea - results.base, used) for ea, used in hits]  # right after a rebase too

    def OnGetSize(self):
        return len(self.hits)

    def OnGetLine(self, n):
        (rva, used), r = self.hits[n], self.results
        ea, i = r.base + rva, r.chunk(rva)
        func = ''
        if i is not None:
            f = r.base + r.root[i]
            func = ida_name.get_name(f) or f'sub_{f:X}'
        text = ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_FORCE_CODE if r.head(rva) else 0) or ''
        return [f'{ea:X}', func, ida_lines.tag_remove(text), used][:len(self.cols)]

    def OnSelectLine(self, n):
        ida_kernwin.jumpto(self.results.base + self.hits[n][0])
        return (ida_kernwin.Choose.NOTHING_CHANGED,)


class action_t(ida_kernwin.action_handler_t):
    def __init__(self, function):
        super().__init__()
        self.function = function

    def activate(self, ctx):
        try:
            self.function()
        except (RuntimeError, OSError) as e:
            ida_kernwin.warning(f'Fastload: {e}')
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class fastload_plugmod_t(ida_idaapi.plugmod_t):
    """One open database."""

    def __init__(self):
        super().__init__()
        self.started = time.time()
        self.finished = False
        self.results = self.hooks = self.decompiler = None
        self.actions = (
            ('fastload:bytes', 'find bytes...', lambda: self.search('bytes', 'Bytes, ?? matches anything')),
            ('fastload:value', 'find number in code...', lambda: self.search('value', 'Number, for example 0x1234')),
            ('fastload:text', 'find instruction text...', lambda: self.search('text', 'Part of an instruction (Intel syntax)')),
            ('fastload:string', 'find uses of a string...', lambda: self.search('string', 'Part of a string')),
            ('fastload:import', 'find uses of an import...', lambda: self.search('import', 'Part of a name, or of module!name')),
            ('fastload:export', 'export names for another build', self.export),
            ('fastload:carry', 'carry names over from another build...', self.carry),
        )
        self.database_hooks = database_hooks_t(self)
        self.database_hooks.hook()

    def begin(self):
        if self.results:
            return
        self.results = open_results()
        if not self.results:
            return
        if not ida_nalt.get_import_module_qty():
            self.results.add_imports()
        self.hooks = visit_hooks_t(self.results)
        self.hooks.hook()
        if ida_hexrays.init_hexrays_plugin():
            self.decompiler = decompiler_hooks_t()
            self.decompiler.hook()
        ida_kernwin.register_timer(50, self.tick)
        for name, label, function in self.actions:
            ida_kernwin.register_action(ida_kernwin.action_desc_t(name, 'Fastload: ' + label, action_t(function)))
            ida_kernwin.attach_action_to_menu('Search/', name, ida_kernwin.SETMENU_APP)
        print(f'[fastload] ready, creating {len(self.results.start)} functions, names and strings in the background')

    def search(self, kind, prompt):
        query = ida_kernwin.ask_str('', 0, prompt)
        if query:
            hits = self.results.find(kind, query)
            hits_t(self.results, f'{len(hits)} hits: {query}', hits).Show()

    def export(self):
        print('[fastload] exported {} names to {}'.format(*self.results.export_names()))

    def carry(self):
        old = ida_kernwin.ask_file(False, '*.*', "The other build's executable (names already exported there)")
        if old:
            print('[fastload] carried over {} of {} names'.format(*self.results.carry_names(old)))

    def tick(self):
        if not self.results:
            return -1  # closed: stops the timer. unregister_timer() can deadlock when a script closes the database.
        r = self.results
        if r.loading or r.rebasing or self.decompiler and self.decompiler.busy():  # IDA runs timers meanwhile
            return 50
        if r.start and not ida_segment.getseg(r.base + r.start[0]):  # a script rebases: only the segments have moved yet
            return 50
        if not self.finished:
            # IDA's window turns it on at some point after start; it would compete for this thread.
            # Yours to switch on once finished.
            ida_auto.enable_auto(False)
        if r.here is not None:
            ea, r.here = r.here, None
            r.visit(ea)
        if r.native:
            r.finish_visited()
            if self.decompiler:
                refresh_pseudocode()
        if r.fill(0.04):
            return 10
        if not self.finished:
            self.finished = True
            seconds = time.time() - self.started
            print(f'[fastload] finished: {ida_funcs.get_func_qty()} functions, {seconds:.0f}s after start')
        return 200

    def run(self, arg):
        return False

    def close(self):
        """Release everything explicitly: the hooks refer back to this object, so it is never collected on its own."""
        if self.results:
            self.hooks.unhook()
            if self.decompiler:
                self.decompiler.unhook()
            for name, _, _ in self.actions:  # they belong to this database
                ida_kernwin.unregister_action(name)
        self.database_hooks.unhook()  # each database gets its own instance
        self.results = self.hooks = self.decompiler = None


class fastload_plugin_t(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_HIDE
    comment = 'Creates functions from fastload results'
    help = ''
    wanted_name = 'Fastload'
    wanted_hotkey = ''

    def init(self):
        return fastload_plugmod_t()

    # Before IDA 8.3 the base class has no default for these.
    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return fastload_plugin_t()
