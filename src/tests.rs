use crate::analysis::*;
use crate::pdb;
use crate::pe::*;
use crate::tables::*;

#[test]
fn switch_cases_belong_to_a_function_without_exception_entry() {
    let mut d = vec![0xccu8; 0x100];
    d[..5].copy_from_slice(&[0x83, 0xf9, 0x01, 0x77, 0x2b]); // cmp ecx,1; ja 0x30
    d[5..12].copy_from_slice(&[0x48, 0x8d, 0x15, 0x0c, 0, 0, 0]); // lea rdx,[0x18]
    d[12..21].copy_from_slice(&[0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
    d[0x18..0x20].copy_from_slice(&[0x08, 0, 0, 0, 0x10, 0, 0, 0]); // table: 0x20, 0x28
    for a in [0x20, 0x28, 0x30] {
        d[a] = 0xc3;
    }
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x100,
        entry: 0,
        dirs: vec![],
        secs: vec![Section { va: 0, vsize: 0x100, raw: 0, rsize: 0x100, exec: true }],
        memory: false,
    };
    assert_eq!(analyze(&img).funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(), vec![(0, 0x31)]);
}
#[test]
fn finds_unreferenced_code_behind_padding() {
    let mut d = vec![0xccu8; 0x200];
    d[0] = 0xc3;
    d[0x10..0x15].copy_from_slice(&[0x48, 0x8d, 0x4a, 0x30, 0xc3]); // lea rcx,[rdx+0x30]; ret
    d[0x20..0x24].copy_from_slice(&[0, 0, 0, 0]); // data, not code
    d[0x30] = 0xc3;
    d[0x100..0x118].copy_from_slice(&[
        0, 0, 0, 0, 1, 0, 0, 0, 0x20, 1, 0, 0, 0x30, 0, 0, 0, 0x31, 0, 0, 0, 0x20, 1, 0, 0,
    ]);
    d[0x120] = 1;
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x100, 24)],
        secs: vec![sec(0, true), sec(0x100, false)],
        memory: false,
    };
    assert_eq!(
        analyze(&img).funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(),
        vec![(0, 1), (0x10, 0x15), (0x30, 0x31)]
    );
}
#[test]
fn reads_compressed_exception_numbers() {
    for (bytes, want) in
        [(&[0x0au8][..], 5), (&[0x01, 0x04], 256), (&[0x03, 0x00, 0x02], 16384), (&[0x0f, 1, 0, 0, 0], 1)]
    {
        let mut o = 0;
        assert_eq!((eh_uint(bytes, &mut o), o), (Some(want), bytes.len()));
    }
}
#[test]
fn mangles_numbers() {
    assert_eq!([0, 1, 10, 64, -1].map(mangle), ["A@", "0", "9", "EA@", "?0"]);
}
#[test]
fn bound_check_in_the_block_that_jumps_here() {
    let mut d = vec![0xccu8; 0x200];
    d[..6].copy_from_slice(&[0x83, 0xf9, 0x01, 0x76, 0x1b, 0xc3]); // cmp ecx,1; jbe 0x20; ret
    d[0x20..0x27].copy_from_slice(&[0x48, 0x8d, 0x15, 0xf9, 0, 0, 0]); // lea rdx,[0x120]
    d[0x27..0x30].copy_from_slice(&[0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
    d[0x40] = 0xc3;
    d[0x50] = 0xc3;
    d[0x100..0x10c].copy_from_slice(&[0, 0, 0, 0, 0x60, 0, 0, 0, 0x10, 1, 0, 0]);
    d[0x110] = 1;
    for (i, t) in [0x40, 0x50, 0x50i32].iter().enumerate() {
        d[0x120 + 4 * i..0x124 + 4 * i].copy_from_slice(&(t - 0x120).to_le_bytes());
    }
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x100, 12)],
        secs: vec![sec(0, true), sec(0x100, false)],
        memory: false,
    };
    assert_eq!(analyze(&img).tables, vec![(0x2e, 0x120, vec![0x40, 0x50])]);
}
#[test]
fn address_taken_and_tail_jump_start_functions() {
    let mut d = vec![0xccu8; 0x200];
    d[..7].copy_from_slice(&[0x48, 0x8d, 0x05, 0x39, 0, 0, 0]); // lea rax,[0x40]
    d[7..12].copy_from_slice(&[0xe9, 0x54, 0, 0, 0]); // jmp 0x60
    d[0x40] = 0xc3;
    d[0x60] = 0xc3;
    d[0x100..0x10c].copy_from_slice(&[0, 0, 0, 0, 0x0c, 0, 0, 0, 0x10, 1, 0, 0]); // exception entry 0..0xc
    d[0x110] = 1;
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x100, 12)],
        secs: vec![sec(0, true), sec(0x100, false)],
        memory: false,
    };
    assert_eq!(
        analyze(&img).funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(),
        vec![(0, 0xc), (0x40, 0x41), (0x60, 0x61)]
    );
}
#[test]
fn follows_calls_and_jump_table() {
    let mut d = vec![0xccu8; 0x200];
    // 0x00: cmp ecx,1; ja 0x40; lea rdx,[rip->0x100]; movsxd rax,[rdx+rcx*4]; add rax,rdx; jmp rax
    d[..5].copy_from_slice(&[0x83, 0xf9, 0x01, 0x77, 0x3b]);
    d[5..12].copy_from_slice(&[0x48, 0x8d, 0x15, 0xf4, 0, 0, 0]);
    d[12..21].copy_from_slice(&[0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
    d[0x40] = 0xc3;
    d[0x50..0x56].copy_from_slice(&[0xe8, 0x2b, 0, 0, 0, 0xc3]); // case 0: call 0x80; ret
    d[0x60] = 0xc3; // case 1
    d[0x80] = 0xc3; // callee, reachable only through case 0
    d[0x100..0x104].copy_from_slice(&(-0xb0i32).to_le_bytes());
    d[0x104..0x108].copy_from_slice(&(-0xa0i32).to_le_bytes());
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![],
        secs: vec![Section { va: 0, vsize: 0x200, raw: 0, rsize: 0x200, exec: true }],
        memory: false,
    };
    let a = analyze(&img);
    assert_eq!(a.tables, vec![(0x13, 0x100, vec![0x50, 0x60])]);
    assert!(a.xrefs.contains(&(0x50, 0x80, Kind::Call)));
    assert_eq!(a.funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(), vec![(0, 0x15), (0x80, 0x81)]);
    assert_eq!(a.heads.count(), 11);
}

#[test]
fn data_between_code_sections_is_not_code() {
    // The gap between the functions at 0 and 0x200 leads through a data section starting with a valid `ret`.
    let mut d = vec![0xccu8; 0x300];
    d[0] = 0xc3;
    d[0x100] = 0xc3;
    d[0x200] = 0xc3;
    let entries = [0u32, 0x100, 0x180, 0x200, 0x201, 0x180];
    for (i, v) in entries.iter().enumerate() {
        d[0x110 + 4 * i..0x114 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    d[0x180] = 1;
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x300,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x110, 24)],
        secs: vec![sec(0, true), sec(0x100, false), sec(0x200, true)],
        memory: false,
    };
    assert_eq!(analyze(&img).funcs.iter().map(|f| f.start).collect::<Vec<_>>(), vec![0, 0x200]);
}

#[test]
fn reads_imports_by_name_and_by_number() {
    let mut d = vec![0u8; 0x200];
    let mut put = |at: usize, v: &[u32]| {
        for (i, v) in v.iter().enumerate() {
            d[at + 4 * i..][..4].copy_from_slice(&v.to_le_bytes());
        }
    };
    put(0x20, &[0x100, 0, 0, 0xc0, 0x180]); // names, -, -, module, addresses; then an empty entry
    put(0x80, &[1, 0xd0, 0, 0x1a0, 0x120]); // delayed: attributes, module, -, addresses, names
    put(0x100, &[0xe0, 0, 3, 1 << 31, 99, 1 << 31]);
    put(0x120, &[9, 1 << 31]);
    for (at, text) in [(0xc0, "WS2_32.dll"), (0xd0, "late.dll"), (0xe2, "alpha")] {
        d[at..at + text.len()].copy_from_slice(text.as_bytes());
    }
    let mut dirs = vec![(0, 0); 16];
    (dirs[1], dirs[13]) = ((0x20, 40), (0x80, 64));
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs,
        secs: vec![Section { va: 0, vsize: 0x200, raw: 0, rsize: 0x200, exec: false }],
        memory: false,
    };
    let row = |at, module: &str, ordinal, name: &str| (at, module.to_string(), ordinal, name.to_string());
    assert_eq!(
        imports(&img),
        vec![
            row(0x180, "WS2_32.dll", None, "alpha"),
            row(0x188, "WS2_32.dll", Some(3), "closesocket"),
            row(0x190, "WS2_32.dll", Some(99), "WS2_32_99"),
            row(0x1a0, "late.dll", Some(9), "late_9"),
        ]
    );
    // x86 has slots of 4 bytes, and the mark for a number in the highest bit of each.
    let mut d = d.clone();
    d[0x104..0x108].copy_from_slice(&(1u32 << 31 | 3).to_le_bytes());
    let img = Image { data: &d, bits: 32, base: 0x40_0000, ..img };
    assert_eq!(
        imports(&img)[..2],
        [row(0x180, "WS2_32.dll", None, "alpha"), row(0x184, "WS2_32.dll", Some(3), "closesocket")]
    );
}

/// An x86 program: code at 0x1000, data at 0x2000, relocations at 0x3000. Loaded at 0x400000.
fn x86_program() -> Vec<u8> {
    let mut d = vec![0u8; 0x4000];
    d[0x1000..0x2000].fill(0xcc);
    let mut put = |at: usize, bytes: &[u8]| d[at..at + bytes.len()].copy_from_slice(bytes);
    // push ebp; mov ebp, esp; mov eax, [ebp+8]; cmp eax, 1; ja 0x1028; jmp [eax*4+0x401020]
    put(
        0x1000,
        &[0x55, 0x8b, 0xec, 0x8b, 0x45, 8, 0x83, 0xf8, 1, 0x77, 0x1d, 0xff, 0x24, 0x85, 0x20, 0x10, 0x40, 0],
    );
    put(0x1012, &[0xe8, 0x49, 0, 0, 0, 0xc3]); // case 0: call 0x1060; ret
    put(0x1018, &[0x68, 0, 0x20, 0x40, 0, 0x59, 0xc3]); // case 1: push 0x402000; pop ecx; ret
    put(0x1020, &[0x12, 0x10, 0x40, 0, 0x18, 0x10, 0x40, 0]);
    put(0x1028, &[0x5d, 0xc3]);
    // push 8; push 0x402020; call 0x1100; call 0x1078; ret, then a `__finally` block, called by the function itself
    put(0x1060, &[0x6a, 8, 0x68, 0x20, 0x20, 0x40, 0, 0xe8, 0x94, 0, 0, 0, 0xe8, 7, 0, 0, 0, 0xc3]);
    put(0x1078, &[0x33, 0xc0, 0xc3]);
    // A constant between the code. It decodes as `inc eax; ret`, but nothing in front of it ends a function.
    put(0x1081, &[0, 0, 0, 0x40, 0xc3]);
    put(0x1100, &[0xc3]);
    put(0x1120, &[0x8b, 0xff, 0x55, 0x8b, 0xec, 0x5d, 0xc3]); // only a pointer in the data leads here
    put(0x1140, &[0xb8, 0x84, 0x10, 0x40, 0, 0xc3]); // uses the constant, but nothing leads here
    put(0x2000, b"some text\0");
    let numbers = [-2i32 as u32, 0, 0, 0, -2i32 as u32, 0, 0x40_1078]; // scope table
    put(0x2020, &numbers.map(u32::to_le_bytes).concat());
    put(0x2040, &0x40_1120u32.to_le_bytes());
    let code = [0x100e, 0x1019, 0x1020, 0x1024, 0x1063, 0x1141].map(|a| (a - 0x1000) | 0x3000u16);
    put(0x3000, &[0x1000u32.to_le_bytes(), 20u32.to_le_bytes()].concat());
    put(0x3008, &code.map(u16::to_le_bytes).concat());
    put(0x3014, &[0x2000u32.to_le_bytes(), 12u32.to_le_bytes()].concat());
    put(0x301c, &[0x3038u16, 0x3040].map(u16::to_le_bytes).concat());
    d
}

#[test]
fn finds_x86_functions() {
    let d = x86_program();
    let sec = |va, exec| Section { va, vsize: 0x1000, raw: va, rsize: 0x1000, exec };
    for relocations in [(0x3000, 0x20), (0, 0)] {
        let img = Image {
            data: &d,
            bits: 32,
            base: 0x40_0000,
            size: 0x4000,
            entry: 0x1000,
            dirs: [vec![(0, 0); 5], vec![relocations]].concat(),
            secs: vec![sec(0x1000, true), sec(0x2000, false)],
            memory: false,
        };
        let a = analyze(&img);
        assert_eq!(a.tables, vec![(0x100b, 0x1020, vec![0x1012, 0x1018])]);
        assert_eq!(
            a.funcs.iter().map(|f| (f.start, f.end, f.root)).collect::<Vec<_>>(),
            vec![
                (0x1000, 0x102a, 0x1000),
                (0x1060, 0x107b, 0x1060),
                (0x1100, 0x1101, 0x1100),
                (0x1120, 0x1127, 0x1120),
                (0x1140, 0x1146, 0x1140),
            ]
        );
        for x in
            [(0x1012, 0x1060, Kind::Call), (0x1018, 0x2000, Kind::Offset), (0x2040, 0x1120, Kind::Pointer)]
        {
            assert!(a.xrefs.contains(&x), "{x:x?}");
        }
        assert_eq!(strings(&img, &a, &[]), vec![(0x2000, 10, false)]);
    }
}

/// Everything the program does with an untrusted file, except writing the results.
fn run_all(data: &[u8]) -> bool {
    let Ok(img) = crate::image(data) else { return false };
    let a = analyze(&img);
    let names = rtti(&img, &a.rel);
    strings(&img, &a, &names);
    imports(&img);
    export_names(&img);
    true
}

/// A file from the Windows folder: x64 in System32, x86 in SysWOW64.
fn system_file(name: &str) -> Vec<u8> {
    let root = std::env::var("SystemRoot").unwrap_or("C:\\Windows".into());
    std::fs::read(format!("{root}\\{name}")).unwrap()
}

#[test]
fn rejects_what_is_not_an_x64_or_x86_pe() {
    let good = system_file("System32\\version.dll");
    assert!(run_all(&good));
    let pe = rd32(&good, 60).unwrap() as usize;
    let with = |at: usize, v: &[u8]| {
        let mut d = good.clone();
        d[at..at + v.len()].copy_from_slice(v);
        d
    };
    for bad in [
        vec![],
        b"MZ".to_vec(),
        b"just some text, long enough to hold a header ".repeat(20),
        good[..pe + 60].to_vec(),
        with(60, &u32::MAX.to_le_bytes()),      // header outside the file
        with(pe + 4, &0xaa64u16.to_le_bytes()), // ARM64
        with(pe + 4, &0x14cu16.to_le_bytes()),  // x86, but with an x64 header
        with(pe + 6, &u16::MAX.to_le_bytes()),  // more sections than the file has room for
        with(pe + 24 + 24, &u64::MAX.to_le_bytes()), // image base at the end of the address space
        with(pe + 24 + 56, &u32::MAX.to_le_bytes()), // image larger than 2 GB
    ] {
        assert!(!run_all(&bad));
    }
    // Sections reaching beyond the stated image size used to crash.
    assert!(run_all(&with(pe + 24 + 56, &0x1000u32.to_le_bytes())));
}

/// In Windows 10, 32-bit system files have this table between the code.
#[test]
fn guard_table_is_not_code() {
    let data = system_file("SysWOW64\\aclui.dll");
    let img = Image::parse(&data).unwrap();
    let table = guard_table(&img);
    assert!(!table.is_empty());
    let a = analyze(&img);
    assert!(table.iter().all(|x| a.funcs.iter().all(|f| x.0 < f.start || x.0 >= f.end)));
}

#[test]
fn survives_truncated_files() {
    for good in ["System32\\version.dll", "SysWOW64\\version.dll"].map(system_file) {
        (0..good.len()).step_by(509).for_each(|n| {
            run_all(&good[..n]);
        });
    }
}

/// Overwrites random values, mostly in headers and data, where the tables are. The seed is fixed.
fn corrupt(name: &str, rounds: usize) {
    let good = system_file(name);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 16) as usize % below
    };
    for _ in 0..rounds {
        let mut d = good.clone();
        for _ in 0..1 + random(60) {
            let at = if random(4) == 0 { random(0x400) } else { random(d.len() - 4) } & !3;
            let near = rd32(&good, random(good.len() - 4) & !3).unwrap();
            let v =
                [0, 1, u32::MAX, i32::MAX as u32, 0x1000, near, near.wrapping_add(4), random(1 << 32) as u32];
            d[at..at + 4].copy_from_slice(&v[random(v.len())].to_le_bytes());
        }
        run_all(&d);
    }
}

#[test]
fn survives_corrupt_headers_and_tables() {
    corrupt("System32\\version.dll", 300);
    corrupt("SysWOW64\\version.dll", 300);
}

#[test]
fn survives_corrupt_cpp_exception_data() {
    corrupt("System32\\msvcp_win.dll", 5);
    corrupt("SysWOW64\\msvcp_win.dll", 5);
}

/// A PDB file with nothing in it but its ID: header, directory map, directory, then stream 1.
fn pdb_file(id: &[u8; 16]) -> Vec<u8> {
    let mut d = vec![0; 512 * 6];
    d[..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
    let mut put = |at: usize, v: u32| d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(32, 512); // page size
    put(52, 3); // page of the directory map
    put(512 * 3, 4); // page of the directory
    // Two streams of 600 and 28 bytes, on pages 1 and 2, and on page 5.
    for (i, v) in [2, 600, 28, 1, 2, 5].into_iter().enumerate() {
        put(512 * 4 + 4 * i, v);
    }
    d[512 * 5 + 12..512 * 5 + 28].copy_from_slice(id);
    d
}

#[test]
fn reads_the_id_of_a_pdb() {
    let good = pdb_file(b"0123456789abcdef");
    assert_eq!(pdb::id(&good), Some(&b"0123456789abcdef"[..]));
    for n in 0..good.len() {
        pdb::id(&good[..n]);
    }
    for at in (32..56).chain(512 * 3..512 * 3 + 4).chain(512 * 4..512 * 4 + 24) {
        let mut bad = good.clone();
        bad[at] = 0xff;
        pdb::id(&bad);
    }
}

#[test]
fn finds_only_the_right_pdb() {
    let dir = std::env::temp_dir().join(format!("fastload pdb {}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (exe, id) = (dir.join("app.exe"), b"0123456789abcdef");
    let name = "D:\\a build\\made up\\app-1.pdb";
    std::fs::write(dir.join("app-1.pdb"), pdb_file(b"another ID here.")).unwrap();
    assert_eq!(pdb::find(&exe, id, name), None);
    std::fs::write(dir.join("app.pdb"), pdb_file(id)).unwrap();
    assert_eq!(pdb::find(&exe, id, name), Some(dir.join("app.pdb")));
    std::fs::write(dir.join("app-1.pdb"), pdb_file(id)).unwrap();
    assert_eq!(pdb::find(&exe, id, name), Some(dir.join("app-1.pdb")));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn reads_the_pdb_record_of_a_program() {
    let mut d = vec![0u8; 0x100];
    d[12] = 2; // CodeView, the second entry is what counts
    d[28 + 12] = 2;
    d[28 + 20] = 0x40;
    let text = b"RSDS0123456789abcdef\x01\0\0\0C:\\my app\\a b.pdb\0";
    d[0x40..0x40 + text.len()].copy_from_slice(text);
    fn image(data: &[u8]) -> Image<'_> {
        Image {
            data,
            bits: 64,
            base: 0x1_4000_0000,
            size: 0x100,
            entry: 0,
            dirs: [vec![(0, 0); 6], vec![(0, 56)]].concat(),
            secs: vec![Section { va: 0, vsize: 0x100, raw: 0, rsize: 0x100, exec: false }],
            memory: false,
        }
    }
    let (id, name) = pdb::record(&image(&d)).unwrap();
    assert_eq!((id, name.as_str()), (&text[..24], "C:\\my app\\a b.pdb"));
    d[0x40 + 27] = b'\t'; // would break pdb.tsv
    assert!(pdb::record(&image(&d)).is_none());
}
/// Targets of the first jump table of a program at 0x1000 that has the image base in r8.
fn cases(parts: &[(usize, &[u8])]) -> Option<Vec<u32>> {
    let mut d = vec![0xccu8; 0x100];
    for (at, bytes) in parts {
        d[*at..at + bytes.len()].copy_from_slice(bytes);
    }
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x1100,
        entry: 0x1000,
        dirs: vec![],
        secs: vec![Section { va: 0x1000, vsize: 0x100, raw: 0, rsize: 0x100, exec: true }],
        memory: false,
    };
    analyze(&img).tables.first().map(|t| t.2.clone())
}
const LOOKUP: &[u8] = &[0x42, 0x0f, 0xb6, 0x84, 0x01, 0x8c, 0x10, 0, 0]; // movzx eax,byte [rcx+r8+0x108c]
const JUMP: &[u8] = &[0x41, 0x8b, 0x8c, 0x80, 0x80, 0x10, 0, 0, 0x49, 0x03, 0xc8, 0xff, 0xe1]; // mov ecx,[r8+rax*4+0x1080]; add rcx,r8; jmp rcx
#[test]
fn table_without_a_check_and_with_an_impossible_case() {
    let table = &[0x60, 0x10, 0, 0, 0, 0, 0, 0, 0x70, 0x10, 0, 0, 0, 2, 0, 2];
    let parts = [(0, LOOKUP), (9, JUMP), (0x60, &[0xc3]), (0x70, &[0xc3]), (0x80, table)];
    assert_eq!(cases(&parts), Some(vec![0x1060, 0, 0x1070]));
}
#[test]
fn check_of_the_looked_up_value() {
    let check = &[0x83, 0xf8, 0x01, 0x77, 0x52]; // cmp eax,1; ja 0x1060
    let table = &[0x60, 0x10, 0, 0, 0x70, 0x10, 0, 0, 0, 0, 0, 0, 9, 9, 0, 1];
    let parts = [(0, LOOKUP), (9, check), (14, JUMP), (0x60, &[0xc3]), (0x70, &[0xc3]), (0x80, table)];
    assert_eq!(cases(&parts), Some(vec![0x1060, 0x1070]));
}
#[test]
fn nothing_runs_past_int3() {
    let parts: [(usize, &[u8]); 6] = [
        (0, &[0x83, 0xf8, 0x01, 0x76, 0x1b, 0xeb, 0x0e]), // cmp eax,1; jbe 0x1020; jmp 0x1015
        (0x15, &[0x83, 0xfa, 0x05, 0x77, 0x56, 0xe8, 0x41, 0, 0, 0, 0xcc]), // cmp edx,5; ja 0x1070; call 0x1060; int3
        (0x20, JUMP),
        (0x60, &[0xc3]),
        (0x70, &[0xc3]),
        (0x80, &[0x60, 0x10, 0, 0, 0x70, 0x10, 0, 0]),
    ];
    assert_eq!(cases(&parts), Some(vec![0x1060, 0x1070]));
}
#[test]
fn jump_between_functions_without_exception_entry() {
    let mut d = vec![0xccu8; 0x100];
    d[..6].copy_from_slice(&[0x85, 0xc9, 0x74, 0x02, 0xeb, 0x1a]); // test ecx,ecx; je 6; jmp 0x20
    d[6] = 0xc3;
    d[0x20..0x23].copy_from_slice(&[0x33, 0xc0, 0xc3]); // xor eax,eax; ret
    let img = Image {
        data: &d,
        bits: 64,
        base: 0x1_4000_0000,
        size: 0x100,
        entry: 0,
        dirs: vec![],
        secs: vec![Section { va: 0, vsize: 0x100, raw: 0, rsize: 0x100, exec: true }],
        memory: false,
    };
    assert_eq!(
        analyze(&img).funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(),
        vec![(0, 7), (0x20, 0x23)]
    );
}
