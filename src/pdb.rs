//! Finds the PDB file (debug symbols) that belongs to a program. Reading its contents is left to IDA.
use crate::Image;
use crate::pe::rd32;
use std::path::{Path, PathBuf};

/// The program's record of its PDB: "RSDS", 16 bytes of ID, 4 bytes of age. Then the name of the PDB, often with its path.
pub fn record<'a>(img: &Image<'a>) -> Option<(&'a [u8], String)> {
    let (rva, size) = img.dir(6);
    let entries = img.at(rva);
    entries[..entries.len().min(size as usize)].as_chunks::<28>().0.iter().find_map(|e| {
        let at = rd32(e, 20)?;
        let id = img.at(at).get(..24).filter(|d| rd32(e, 12) == Some(2) && d.starts_with(b"RSDS"))?;
        let name = img.at(at)[24..].split(|&b| b == 0).next()?;
        let name = String::from_utf8_lossy(&name[..name.len().min(4096)]).into_owned();
        (!name.is_empty() && !name.contains(char::is_control)).then_some((id, name))
    })
}

/// ID of a PDB file. It is a small file system: the directory (stream sizes, then the pages of each stream) is itself
/// spread over pages, and stream 1 starts with version, signature, age and the ID.
pub fn id(d: &[u8]) -> Option<&[u8]> {
    if !d.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0") {
        return None;
    }
    let page = rd32(d, 32).filter(|p| (512..=65536).contains(p))? as usize;
    let map = rd32(d, 52)? as usize * page;
    let directory = |i: usize| rd32(d, rd32(d, map + 4 * i / page * 4)? as usize * page + 4 * i % page);
    let streams = directory(0)? as usize;
    let first_size = directory(1).filter(|&s| s != u32::MAX)? as usize;
    let info = directory(1 + streams + first_size.div_ceil(page))? as usize * page;
    d.get(info + 12..info + 28)
}

/// The PDB next to the program, or where the program says it was built, if its ID is the right one.
pub fn find(program: &Path, id_wanted: &[u8], name: &str) -> Option<PathBuf> {
    let file_name = name.rsplit(['\\', '/']).next().unwrap_or(name);
    // Only drive paths: a network path in an untrusted file would make Windows log in to that computer.
    let built = (name.as_bytes().get(1..3) == Some(b":\\")).then(|| PathBuf::from(name));
    [Some(program.with_file_name(file_name)), Some(program.with_extension("pdb")), built]
        .into_iter()
        .flatten()
        .find(|p| p.is_file() && crate::open(&p.to_string_lossy()).is_ok_and(|d| id(&d) == Some(id_wanted)))
}
