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

Compared with IDA's finished analysis, fastload found 2819 of 2820 functions in the first file and 7146 of 7357 in the
second. Nearly all of the missing ones are stubs of 14 to 17 bytes that are only reached by a jump. It also lists 211
and 20 functions that IDA does not; these were not checked one by one.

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

Get the zip from the releases page, or build it yourself (see below). Copy `fastload.exe` and the folders `loaders` and
`plugins` into your IDA user folder, which is normally:

```
%APPDATA%\Hex-Rays\IDA Pro
```

If you have set the `IDAUSR` environment variable, use that folder instead.

Then open a file as usual. "Fastload x64 PE" or "Fastload x86 PE" is now first in the list of formats. Pick IDA's own
"Portable executable" to open a file without fastload. To uninstall, delete `fastload.exe`, `loaders\fastload.py` and
`plugins\fastload_plugin.py`.

To try it without installing, set `IDADIR` to your IDA folder and drop a file on `fastload-ida.cmd`:

```
setx IDADIR "C:\Program Files\IDA Professional 9.3"
```

The results are written to a folder next to the file, `name.exe.fastload`, so the file has to be somewhere you can
write to. Keep that folder as long as you use the database.

## In IDA

The Search menu has seven more entries:

- **find bytes**: `48 8B ?? 05`, where `??` matches anything
- **find number in code**: a constant or offset, such as `0x1234`
- **find instruction text**: part of an instruction, such as `cpuid`
- **find uses of a string**: every place that refers to a string with this text in it
- **find uses of an import**: every place that uses an import, such as `CreateFile` or `kernel32!CreateFileW`
- **export names for another build**, **carry names over from another build**: open the old version and export its names,
  then open the new version and choose the old file. Functions are paired when their code is the same apart from
  addresses, or when paired functions call them at the same place. Names you already gave are kept.

## Symbols (PDB files)

If the program's PDB file is next to it, or still where the program was built, its function names, types and local
variables are loaded on their own. Only the PDB of exactly that build is used, and nothing is downloaded. IDA's own PDB
plugin does the loading, and IDA does not respond during that time: about 19 seconds for a PDB of 90 MB.

For Microsoft's own files, or a PDB somewhere else, use File > Load file > PDB file.

## Without IDA

```
fastload <pe> <outdir>
fastload find <pe> <outdir> bytes|value|text|string|import <query>
fastload match <old pe> <old outdir> <new pe> <new outdir>
```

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
- Damaged files give an error or partial results. A file built on purpose to waste time or memory still can.

## License

MIT
