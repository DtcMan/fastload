# fastload

Opens large Windows programs in IDA much faster: you can start working right away instead of waiting for the initial
analysis to finish. Works with 64-bit and 32-bit files.

A small Rust program finds the functions, instructions, references, strings, jump tables and C++ class names of an
exe or dll, using all CPU cores. An IDA loader and plugin put the results into the database. The function you look at
is completed first, the rest follows while IDA is idle. Try and catch blocks are added too, and
C++ `catch` shows up in 64-bit pseudocode.

It is not a replacement for IDA or a port of it. You need your own copy of IDA.

## Numbers

Measured on a Ryzen 7 4800H with IDA 9.3, on two 64-bit DLLs that come with Windows 10.

| | winhttp.dll (1.1 MB) | d3dcompiler_47.dll (4.5 MB) |
| --- | --- | --- |
| fastload.exe on its own | 0.03 s | 0.05 s |
| IDA with fastload: ready to browse | 1.0 s | 1.0 s |
| IDA with fastload: background work finished | 14 s | 46 s |
| IDA alone: analysis finished | 12 s | 50 s |

So these files are ready to work with about 12 and 50 times sooner.

Compared with IDA's finished analysis, fastload found all 2820 functions in the first file and all 7357 in the second. It
also lists 211 and 20 functions that IDA does not; these were not checked one by one.

In 14 32-bit files it found 34,430 of the 34,627 functions IDA lists, and 1,122 that IDA does not. These
programs have no table of their functions, so fastload finds them by following the code. 0.03% of IDA's instructions are
missing, and as many are listed that IDA does not have.

The one part that does not get faster is IDA's own complete analysis of every function. It runs in the background while
you work, and can take many hours for a very large program. Until it gets there, functions you have not visited yet have
their address, size and name, but no finished stack frame.

## Which IDA versions

| IDA | |
| --- | --- |
| 9.4 and 9.5 | Should work, not tested. Every IDA function it uses was compared with 9.3 in the published SDK: some are deprecated, none are gone. |
| 9.3 | Tested. |
| 7.5 to 9.2 | Should work, not tested. The IDA functions it uses were looked up in the published IDAPython sources for 7.5, 7.7, 8.4 and 9.1. |
| 7.4 and older | Does not work: the plugin interface it uses was added in 7.5. |
| IDA Free | Does not work: it has no IDAPython. |

- Windows only, with IDAPython on Python 3.8 or newer. IDA 9.5 itself needs 3.11 or newer.
- x64 and x86 exe, dll and sys files. Everything else opens in IDA as usual.
- Before IDA 9.0, use `ida64.exe` for 64-bit files. 32-bit files should work in `ida.exe` and `ida64.exe`.
- Pseudocode (F5) needs a Hex-Rays decompiler license, as always. It was not tested on 32-bit files, because the IDA used
  for testing only has the 64-bit decompiler.

## Install

1. Get the zip from the releases page and unpack it, or build it yourself (see below).
2. Open your IDA user folder. Normally you can paste this into the address bar of Explorer. If you have set the
   `IDAUSR` environment variable, use that folder instead.

   ```
   %APPDATA%\Hex-Rays\IDA Pro
   ```

3. Copy `fastload.exe` and the folders `loaders` and `plugins` into it. `fastload.exe` has to be next to the two
   folders, not inside one of them.
4. Restart IDA.

To update, replace the same files. To uninstall, delete `fastload.exe`, `loaders\fastload.py` and
`plugins\fastload_plugin.py`.

To try it without installing, set `IDADIR` to your IDA folder and drop a file on `fastload-ida.cmd`:

```
setx IDADIR "C:\Program Files\IDA Professional 9.3"
```

## Open a file

1. Put the exe, dll or sys file in a folder you can write to, such as one on your desktop. Not `Program Files` or
   `System32`.
2. Open it in IDA. In the list of formats, "Fastload x64 PE" or "Fastload x86 PE" is first. Select it and press OK. To
   open a file without fastload, pick IDA's own "Portable executable" instead.
3. When the Output window says `[fastload] ready`, you can start. The rest is filled in while IDA is idle, and
   `[fastload] finished` shows when that is done.

You do not have to wait for the end: go to a function, and it is completed first. IDA itself works as usual, for example
`G` to go to an address or name, `X` for the places that use something, `N` to rename and `F5` for pseudocode.

Save the database as usual, and open the saved database next time. fastload keeps its results in a folder next to the
file, `name.exe.fastload`. Keep the file and that folder where they are as long as you use the database: the searches
need both.

## Search

These are in the Search menu, and each name starts with "Fastload:". They search the whole program, also the parts IDA
has not finished yet. The hits open in a list; double-click one to go there.

| Entry | What to type | Good to know |
| --- | --- | --- |
| **find uses of a string** | part of the text: `connection failed` | Finds the code that uses the text, not only the text. Capital letters do not matter. |
| **find uses of an import** | part of the name: `CreateFile`, or with the module: `kernel32!CreateFileW` | `ntdll!` finds the uses of everything from that module. Windows' own files often import from modules named `api-ms-win-...`, so leave out the module there. |
| **find number in code** | `0x1234`, `4660` or `-1` | Finds constants and offsets. Without `0x` it is a decimal number, and `1234h` does not work. |
| **find bytes** | `48 8B ?? 05` | A space between the bytes, `??` matches any byte. |
| **find instruction text** | part of an instruction: `cpuid`, `xor eax, eax`, `[rcx+0x18]` | Written a bit differently than in IDA: a space after the comma, `0x18` instead of `18h`, and no `ptr`. |

To find out where a program shows a message, for example, use **find uses of a string** with a part of that message, and
press `F5` at one of the hits.

## Carry names over to a new version

When a program is updated, you do not have to name its functions again:

1. Keep the old and the new version in different folders if their files have the same name.
2. Open the database of the old version and choose Search > **export names for another build**. It has to be a database
   that was made with fastload.
3. Open the new version with fastload and choose Search > **carry names over from another build**.
4. Select the exe or dll of the old version. Not its database, and not the `.fastload` folder.

The Output window shows how many names were carried over. Functions are paired when their code is the same apart from
addresses, or when paired functions call them at the same place, so functions that were changed can be left out. Names
you already gave in the new version are kept. Only function names are carried over, not comments, types or variables.

## Symbols (PDB files)

A PDB file has the real names of a program's functions, its types and its local variables. Most programs are published
without one.

- If the PDB is next to the program, or still where the program was built, it is loaded on its own. Put it there before
  you open the program for the first time.
- For a PDB somewhere else, and for Microsoft's own files, use File > Load file > PDB file. fastload downloads nothing.

Only the PDB of exactly that build is loaded on its own. IDA's own PDB plugin does the loading, and IDA does not respond
during that time: about 19 seconds for a PDB of 90 MB.

## If something does not work

| What you see | What to do |
| --- | --- |
| "Fastload x64 PE" is not in the list of formats | Check that `loaders\fastload.py` is in the IDA user folder, and that the file is an x64 or x86 program. Before IDA 9.0, use `ida64.exe` for x64. |
| `cannot run ...fastload.exe` in the Output window | `fastload.exe` is missing. It has to be next to the folders `loaders` and `plugins`. |
| The file does not load, and the Output window says access is denied | Copy the file to a folder you can write to. |
| No "Fastload:" entries in the Search menu | The database was made without fastload, or the file or its `.fastload` folder was moved. Move it back, or open the exe or dll again as a new database. |
| `bad number` or `bad byte pattern` | See the table under Search for how to write it. |
| `names.tsv` not found when carrying names over | Export the names in the database of the old version first. |
| An old database does not have what a new fastload version adds | Open the exe or dll again as a new database. |

## Without IDA

```
fastload <pe> <outdir>
fastload find <pe> <outdir> bytes|value|text|string|import <query>
fastload match <old pe> <old outdir> <new pe> <new outdir>
```

The first command analyses a program and writes the results to a folder. The other two need those results. For example:

```
fastload C:\files\program.exe C:\files\results
fastload find C:\files\program.exe C:\files\results import CreateFile
```

`find` prints the address of each hit, and `match` the old and the new address of each function it paired and how it was
paired. All addresses are in hex and relative to the image base: add that, often `0x140000000` or `0x180000000`, to get
the address in IDA. In IDA, the results are in the `.fastload` folder next to the file, and `find` works on that too.

The `.bin` files are little-endian 32-bit numbers. All addresses are relative to the image base.

| File | Content |
| --- | --- |
| `layout.txt` | `file`, or `memory` for a raw memory dump |
| `funcs.bin` | start, end, root. A range with a different root is a separate part of the function at that root. In 32-bit files, a part that several functions share is listed for each. |
| `heads.bin` | one bit per address, set where an instruction starts |
| `xref_to.bin`, `xref_from.bin` | references, sorted by target |
| `tables.bin` | jump tables: jump, table, count, then the targets, 0 for a case that cannot happen |
| `unresolved.bin` | indirect jumps that were not understood |
| `strings.bin` | address, length in bytes with terminator, 1 if UTF-16 |
| `imports.tsv` | address in hex, module, ordinal if imported by number, name |
| `exports.tsv`, `rtti.tsv` | address in hex, name |
| `pdb.tsv` | PDB record of the program in hex, name of its PDB, path of the PDB if it was found |

## Build

Needs Rust 1.88 or newer.

```
cargo test
cargo build --release
copy target\release\fastload.exe ida
```

The `ida` folder then has everything the install step needs. The tests use DLLs from your own Windows folder.
The IDA part has three tests of its own, which need IDA 9 or newer with a license: `ida_imports.py`, `ida_pdb.py` and
`ida_x86.py`. Run them like this: `python tests/ida_x86.py <IDA folder>`.

## Limits

- Packed or encrypted code cannot be read from the file, because it is only unpacked when the program runs. For UPX, run
  `upx -d` on the file first. For other packers, open a memory dump of the running program.
- Memory dumps can be raw copies of the loaded program or rebuilt PE files. They need intact PE headers, and raw copies
  of 64-bit programs also need their exception table. Code that a packer turned into its own virtual machine stays
  unreadable, and some imports can be missing.
- IDA does not respond while try blocks are added. That takes under a second for most files, and about two minutes for a
  program of 200 MB.
- Compressed PDB files (MSFZ) are not recognized.
- Edit > Segments > Rebase program works at any time. A script that rebases should wait for `[fastload] finished`, or a
  few functions can lose their stack frame. Do not move a single segment: pointers to it, and what fastload does and
  finds there, keep the old address.
- Damaged files give an error or partial results. A file built on purpose to waste time or memory still can.

## License

MIT
