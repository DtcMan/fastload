//! What x86 programs need because they have no exception table: it lists the functions of an x64 program with their
//! ranges, handlers and parts. Here they follow from calls, pointers, exception data and the flow of the code.
use crate::analysis::{Bits, Ctx, Tables, ends_flow};
use crate::pe::{Image, rd32};
use crate::tables::{Range, text_at};
use iced_x86::{Code, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};

/// Extra ways through the code: from an instruction to places that are only reached by an exception.
pub type Edges = HashMap<u32, Vec<u32>>;

/// Length of the filler between functions or in front of loops at the start of `d`: int3, and instructions that do
/// nothing, such as `lea esp, [esp+0]`.
fn padding(d: &[u8]) -> usize {
    let mut n = 0;
    loop {
        n += match d.get(n..) {
            Some([0xcc | 0x90, ..]) => 1,
            Some([0x66, 0x90, ..]) => 2,
            Some([0x8d, 0x49, 0, ..]) => 3,
            Some([0x8d, 0x64, 0x24, 0, ..]) => 4,
            Some([0x8d, 0x9b, 0, 0, 0, 0, ..]) => 6,
            Some([0x8d, 0xa4, 0x24, 0, 0, 0, 0, ..]) => 7,
            _ => return n,
        }
    }
}

/// Where execution goes on after the `catch` block at `start`: it returns that address.
fn after_catch(img: &Image, start: u32) -> Vec<u32> {
    let (mut seen, mut stack, mut out) = (HashSet::new(), vec![start], vec![]);
    while let Some(from) = stack.pop() {
        let mut last = None; // address in eax, and how many instructions ago it got there
        for i in img.decoder(from) {
            if i.is_invalid() || seen.len() > 5000 || !seen.insert(i.ip()) {
                break;
            }
            if i.mnemonic() == Mnemonic::Ret {
                out.extend(last.filter(|l: &(u32, u32)| l.1 < 4).map(|l| l.0));
            }
            if i.op0_kind() == OpKind::NearBranch32 && i.flow_control() != FlowControl::Call {
                stack.extend(img.rva(i.near_branch_target()).filter(|&t| img.exec(t)));
            }
            if ends_flow(&i) || i.code() == Code::Int3 {
                break;
            }
            last = if i.code() == Code::Mov_r32_imm32 && i.op0_register() == Register::EAX {
                img.rva(i.immediate32() as u64).filter(|&t| img.exec(t)).map(|t| (t, 0))
            } else {
                last.map(|(t, n)| (t, n + 1))
            };
        }
    }
    out
}

/// Handlers and cleanup code in the exception data of a C++ function at `info`.
fn cpp_handlers(img: &Image, info: u32) -> Option<Vec<u32>> {
    let d = img.at(info);
    if !matches!(rd32(d, 0)? & 0x1fff_ffff, 0x1993_0520..=0x1993_0522) {
        return None;
    }
    let mut out = vec![];
    let unwind = img.pointer(d, 8).map_or(&[][..], |at| img.at(at));
    for i in 0..rd32(d, 4)?.min(65536) as usize {
        out.extend(img.pointer(unwind, 8 * i + 4)); // an entry without cleanup has none
    }
    let tries = img.pointer(d, 16).map_or(&[][..], |at| img.at(at));
    for i in 0..rd32(d, 12)?.min(65536) as usize {
        let Some(catches) = img.pointer(tries, 20 * i + 16) else { break };
        for k in 0..rd32(tries, 20 * i + 12)?.min(1024) as usize {
            let Some(block) = img.pointer(img.at(catches), 16 * k + 12).filter(|&t| img.exec(t)) else {
                continue;
            };
            out.push(block);
            out.extend(after_catch(img, block));
        }
    }
    out.retain(|&t| img.exec(t));
    Some(out)
}

/// Filters and handlers of `__try` blocks, from a scope table at `at`: the older format, or the one with a cookie.
fn scopes(img: &Image, at: u32) -> Option<Vec<u32>> {
    let d = img.at(at);
    let (last, first) = match rd32(d, 0)? {
        u32::MAX => (u32::MAX, 0),
        _ => (u32::MAX - 1, 16),
    };
    let mut out = vec![];
    for i in 0..1024 {
        let o = first + 12 * i;
        let (Some(outer), Some(filter)) = (rd32(d, o), rd32(d, o + 4)) else { break };
        let handler = img.pointer(d, o + 8).filter(|&h| img.exec(h));
        let filter =
            if filter == 0 { Some(None) } else { img.pointer(d, o + 4).filter(|&f| img.exec(f)).map(Some) };
        // The first block is never inside another one.
        let (true, Some(h), Some(f)) = (outer == last || (outer as usize) < i, handler, filter) else {
            break;
        };
        out.push(h);
        out.extend(f);
    }
    (!out.is_empty()).then_some(out)
}

/// The code that an instruction using the address `t` names for exceptions: a function registers the scope table of
/// its `__try` blocks, or a stub that passes its C++ exception data on.
pub fn handlers(img: &Image, t: u32) -> Option<Vec<u32>> {
    // System DLLs keep their tables between the code, so the section does not tell them apart.
    if let Some(v) = scopes(img, t) {
        return Some(v);
    }
    if !img.exec(t) {
        return None;
    }
    for i in img.decoder(t).into_iter().take(16) {
        if i.code() == Code::Mov_r32_imm32
            && let Some(mut out) = img.rva(i.immediate32() as u64).and_then(|info| cpp_handlers(img, info))
        {
            out.push(t);
            return Some(out);
        }
        if i.is_invalid() || ends_flow(&i) {
            break;
        }
    }
    None
}

/// Every handler named by C++ exception data anywhere in the file.
pub fn all_cpp_handlers(img: &Image) -> Vec<u32> {
    img.secs
        .par_iter()
        .flat_map(|s| {
            let d = img.at(s.va).as_chunks::<4>().0;
            d.par_iter()
                .enumerate()
                .filter(|(_, b)| b[3] & 0x1f == 0x19 && b[2] == 0x93)
                .flat_map_iter(|(i, _)| cpp_handlers(img, s.va + 4 * i as u32).unwrap_or_default())
        })
        .collect()
}

/// Whether the pointer at `at` looks like part of a scope table: outer block, filter, handler.
pub fn in_scope_table(img: &Image, at: u32) -> bool {
    let number = |at: u32| rd32(img.at(at), 0);
    let block = |at: u32| number(at).is_some_and(|n| !(32..u32::MAX - 1).contains(&n));
    let code = |at: u32| img.pointer(img.at(at), 0).is_some_and(|t| img.exec(t));
    block(at.wrapping_sub(8)) && (code(at.wrapping_sub(4)) || number(at.wrapping_sub(4)) == Some(0))
        || block(at.wrapping_sub(4)) && code(at.wrapping_add(4))
}

impl Ctx<'_> {
    /// Whether the instruction before `rva` continues there.
    pub fn flows_into(&self, rva: u32) -> bool {
        (rva.saturating_sub(15)..rva).any(|h| {
            self.heads.get(h) && {
                let i = self.img.decoder(h).decode();
                i.next_ip() == self.img.base + rva as u64 && !ends_flow(&i) && i.code() != Code::Int3
            }
        })
    }

    /// Whether code can start a function at `rva`: it begins like one, or the bytes in front end one. Tables and other
    /// data between the code often decode as instructions too.
    fn looks_like_start(&self, rva: u32) -> bool {
        let img = self.img;
        let begins = match img.at(rva) {
            [0x8b, 0xff, ..] | [0x55, 0x8b, 0xec, ..] | [0x55, 0x89, 0xe5, ..] => true, // mov edi, edi; push ebp
            [0x51 | 0x53 | 0x55 | 0x56 | 0x57, ..] | [0x81 | 0x83, 0xec, ..] => true,   // push; sub esp
            [0x6a, _, 0x68 | 0xb8, ..] | [0xff, 0x25, ..] | [0x8b, _, 0x24, ..] => true,
            [0x68 | 0xa1 | 0xb8 | 0xb9, ..] => self.relocated.as_ref().is_some_and(|r| r.get(rva + 1)),
            _ => false,
        };
        let before = img.at(rva.saturating_sub(5));
        begins
            || matches!(before, [_, _, _, _, 0xc3 | 0xcc | 0x90, ..] | [_, _, 0xc2, _, 0, ..] | [0xe9, ..])
            || matches!(before, [_, _, _, 0xeb, _, ..])
            || (rva.saturating_sub(15)..rva)
                .any(|h| self.heads.get(h) && img.decoder(h).decode().next_ip() == img.base + rva as u64)
    }

    /// Whether the code that `rva` leads to is what a compiler makes. Data between the code often decodes too, but soon
    /// has an instruction that programs do not use, or an address that is none.
    fn looks_compiled(&self, rva: u32) -> bool {
        use Mnemonic::*;
        let (img, mut seen, mut todo) = (self.img, HashSet::new(), vec![rva]);
        while let Some(at) = todo.pop() {
            let mut dec = img.decoder(at);
            while seen.len() < 256 && dec.can_decode() {
                let i = dec.decode();
                let ip = (i.ip() - img.base) as u32;
                if self.heads.get(ip) || !seen.insert(ip) {
                    break;
                }
                let odd = matches!(
                    i.mnemonic(),
                    Aaa | Aad
                        | Aam
                        | Aas
                        | Arpl
                        | Bound
                        | Cli
                        | Cmc
                        | Daa
                        | Das
                        | Enter
                        | Hlt
                        | In
                        | Insb
                        | Insd
                        | Insw
                        | Into
                        | Iret
                        | Iretd
                        | Lds
                        | Les
                        | Loop
                        | Loope
                        | Loopne
                        | Out
                        | Outsb
                        | Outsd
                        | Outsw
                        | Popa
                        | Popad
                        | Retf
                        | Salc
                        | Sti
                );
                let fixed = i.memory_displ_size() == 4
                    && (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory)
                    && (i.memory_base(), i.memory_index()) == (Register::None, Register::None)
                    && !matches!(i.segment_prefix(), Register::FS | Register::GS)
                    && i.memory_displacement32() >> 16 != 0x7ffe; // shared with the kernel, at the same place in all programs
                let is_address = || match &self.relocated {
                    Some(r) => r.get(ip + dec.get_constant_offsets(&i).displacement_offset() as u32),
                    None => {
                        img.rva(i.memory_displacement32() as u64).is_some_and(|a| img.section(a).is_some())
                    }
                };
                if i.is_invalid() || odd || fixed && !is_address() {
                    return false;
                }
                if i.is_jcc_short_or_near() || i.is_jmp_short_or_near() || i.is_call_near() {
                    let to = i.near_branch_target().wrapping_sub(img.base) as u32;
                    if !img.exec(to) {
                        return false;
                    }
                    if !i.is_call_near() {
                        todo.push(to);
                    }
                }
                if ends_flow(&i) || i.code() == Code::Int3 {
                    break;
                }
            }
        }
        true
    }

    /// Whether a pointer in data to `rva` points to a function, and not to a place inside one or to data.
    pub fn is_function(&self, rva: u32) -> bool {
        self.img.exec(rva)
            && if self.heads.get(rva) {
                !self.flows_into(rva)
            } else {
                self.looks_like_start(rva)
                    && self.plausible(rva)
                    && text_at(self.img, rva).is_none()
                    && self.looks_compiled(rva)
            }
    }

    /// The instructions from `rva` on, up to the first that does not simply continue. A function calls its `__finally`
    /// block a few instructions behind the place that the scope table names.
    pub fn first_steps(&self, rva: u32) -> impl Iterator<Item = u32> {
        let code =
            self.img.decoder(rva).into_iter().take(6).take_while(|i| i.flow_control() == FlowControl::Next);
        code.map(|i| (i.next_ip() - self.img.base) as u32)
    }

    /// Functions that nothing refers to, between `from` and `to`: whatever decodes cleanly behind padding.
    pub fn unreferenced(&self, from: u32, to: u32, tables: &HashMap<u32, u32>, data: &Bits) -> Vec<u32> {
        let (img, mut at, mut found) = (self.img, from, vec![]);
        while at < to && to - at <= 0x10000 {
            at += padding(img.at(at)) as u32;
            if let Some(&end) = tables.get(&at) {
                at = end;
                continue;
            }
            if at >= to || !img.exec(at) || self.heads.get(at) {
                break;
            }
            let mut end = at;
            if !data.get(at)
                && text_at(img, at).is_none()
                && self.looks_like_start(at)
                && let Some(e) = self.flow_end(at)
                && self.looks_compiled(at)
            {
                found.push(at);
                end = e;
            }
            // On to the next multiple of 16 behind padding.
            at = (end + 1).next_multiple_of(16);
            while at < to && !matches!(img.at(at - 1).first(), Some(0xcc | 0x90)) {
                at += 16;
            }
        }
        found
    }

    /// Whether `rva` starts a function and cannot be a place inside of one: it has the usual first instructions, or it
    /// is on a multiple of 16 behind int3.
    pub fn is_clear_start(&self, rva: u32) -> bool {
        let img = self.img;
        // push size; push scope table: a function with `__try` blocks.
        let guarded = |d: &[u8]| {
            matches!(d, [0x6a, _, 0x68, ..]) && img.pointer(d, 3).is_some_and(|t| scopes(img, t).is_some())
        };
        matches!(img.at(rva), [0x8b, 0xff, ..] | [0x55, 0x8b, 0xec, ..] | [0xff, 0x25, ..])
            || guarded(img.at(rva))
            || rva.is_multiple_of(16) && img.at(rva.saturating_sub(2)).starts_with(&[0xcc, 0xcc])
    }

    /// Whether a jump leads to another function and not to a part of the same one.
    pub fn jumps_away(&self, from: u32, to: u32) -> bool {
        let padded = || matches!(self.img.at(to.saturating_sub(1)).first(), Some(0xcc | 0x90));
        let far = to.is_multiple_of(16) && from.abs_diff(to) > 0x1000 && padded();
        (far || self.is_clear_start(to)) && !self.flows_into(to)
    }

    /// Recognise a jump through a table of addresses: `jmp [table + 4 * index]`, or the same with a load in front.
    /// Returns the table, its targets, and the entry width if the table size is a guess, else 0.
    pub fn jump_table32(&self, jmp: u32) -> Option<(u32, Vec<u32>, usize)> {
        let img = self.img;
        let jump = img.decoder(jmp).decode();
        let prev = self.before(jmp);
        let sets = |i: &Instruction, r: Register| {
            i.op_count() > 0
                && i.op0_kind() == OpKind::Register
                && i.op0_register().full_register32() == r
                && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push)
        };
        let (load, next) = if jump.op0_kind() == OpKind::Memory {
            (&jump, 0)
        } else {
            let p = prev.iter().position(|i| sets(i, jump.op0_register()))?;
            (prev.get(p).filter(|i| i.mnemonic() == Mnemonic::Mov && i.op1_kind() == OpKind::Memory)?, p + 1)
        };
        if load.memory_index_scale() != 4 || load.memory_base() != Register::None {
            return None;
        }
        let table = img.rva(load.memory_displacement64())?;
        // Nearest bound check: cmp x, N followed by ja/jae.
        let bound = prev.get(next..)?.windows(2).find_map(|w| {
            let n = match w[0].mnemonic() {
                Mnemonic::Ja | Mnemonic::Jbe => 1,
                Mnemonic::Jae | Mnemonic::Jb => 0,
                _ => return None,
            };
            (w[1].mnemonic() == Mnemonic::Cmp
                && !matches!(w[1].op1_kind(), OpKind::Register | OpKind::Memory))
            .then(|| w[1].immediate(1) as u32 as usize + n)
        });
        // Or a mask, as in memcpy: and index, 3.
        let mask = || {
            let i = prev[next..].iter().find(|i| sets(i, load.memory_index()))?;
            (i.mnemonic() == Mnemonic::And && i.op1_kind() == OpKind::Immediate8to32)
                .then(|| i.immediate(1) as u8 as usize + 1)
        };
        let bound = mask().or(bound);
        // A byte lookup in front of the table: the table size is the largest looked-up value + 1.
        let lookup = prev[next..].iter().find(|i| sets(i, load.memory_index())).filter(|i| {
            i.mnemonic() == Mnemonic::Movzx && i.op1_kind() == OpKind::Memory && i.memory_size().size() == 1
        });
        let lookup = lookup.and_then(|i| img.rva(i.memory_displacement64())).filter(|&t| t >= 0x1000);
        let n = match (lookup, bound) {
            (Some(t), Some(n)) => img.at(t).get(..n)?.iter().max().map(|&m| m as usize + 1)?,
            (Some(_), None) => return None,
            (None, n) => n.unwrap_or(4096),
        };
        // Without a bound, a table outside the code is more likely one of functions.
        if n > 65536 || bound.is_none() && !img.exec(table) {
            return None;
        }
        let d = img.at(table);
        let targets: Vec<u32> = (0..n)
            .map_while(|i| {
                let known = || self.relocated.as_ref().is_none_or(|r| r.get(table + 4 * i as u32));
                img.pointer(d, 4 * i).filter(|&t| img.exec(t) && known())
            })
            .collect();
        (!targets.is_empty() && (bound.is_none() || targets.len() == n)).then_some((
            table,
            targets,
            if bound.is_some() { 0 } else { 4 },
        ))
    }

    /// Everything reached from `start` without entering another function: sorted, as ranges.
    fn reach(&self, start: u32, tables: &Tables, edges: &Edges) -> Vec<(u32, u32)> {
        let (img, mut seen, mut stack, mut spans) = (self.img, HashSet::new(), vec![start], vec![]);
        while let Some(from) = stack.pop() {
            if !img.exec(from) || seen.contains(&from) || from != start && self.starts.get(from) {
                continue;
            }
            let (mut dec, mut end) = (img.decoder(from), from);
            while dec.can_decode() {
                let ip = (dec.ip() - img.base) as u32;
                if ip != start && self.starts.get(ip) || !self.heads.get(ip) || !seen.insert(ip) {
                    break;
                }
                let i = dec.decode();
                end = ip + i.len() as u32;
                if i.op0_kind() == OpKind::NearBranch32 && i.flow_control() != FlowControl::Call {
                    stack.extend(img.rva(i.near_branch_target()));
                }
                if let Some(&(_, targets)) = tables.get(&ip) {
                    stack.extend(targets);
                }
                stack.extend(edges.get(&ip).into_iter().flatten());
                if ends_flow(&i) || i.code() == Code::Int3 {
                    break;
                }
            }
            if from < end {
                spans.push((from, end));
            }
        }
        spans.sort_unstable();
        spans
    }

    /// The ranges of all functions. A part that several functions share is listed for each of them.
    pub fn functions32(&self, starts: &[u32], tables: &Tables, edges: &Edges) -> Vec<Range> {
        let padding = |from: u32, to: u32| {
            to <= from || to - from <= 15 && !(from..to).any(|a| self.heads.get(a)) // only alignment
        };
        let mut parts: Vec<Range> = starts
            .par_iter()
            .flat_map_iter(|&root| {
                let mut out: Vec<Range> = vec![];
                for (start, end) in self.reach(root, tables, edges) {
                    match out.last_mut() {
                        Some(last) if start != root && padding(last.end, start) => {
                            last.end = last.end.max(end)
                        }
                        _ => out.push(Range { start, end, root }),
                    }
                }
                out
            })
            .collect();
        parts.par_sort_unstable_by_key(|r| (r.start != r.root, r.start, r.root));
        let tails = parts.split_off(parts.partition_point(|r| r.start == r.root));
        let mut funcs = parts;
        // Functions can share the end of a part, so cut all of them where one of them starts or ends, or at a function.
        let mut cuts: Vec<u32> = tails.iter().flat_map(|r| [r.start, r.end]).collect();
        cuts.par_sort_unstable();
        cuts.dedup();
        let pieces: Vec<Range> = tails
            .par_iter()
            .flat_map_iter(|r| {
                let inside =
                    &cuts[cuts.partition_point(|&c| c < r.start)..cuts.partition_point(|&c| c <= r.end)];
                inside.windows(2).filter_map(|w| {
                    let before = funcs.partition_point(|f| f.start <= w[0]);
                    let start = before.checked_sub(1).map_or(w[0], |i| w[0].max(funcs[i].end));
                    let end = funcs.get(before).map_or(w[1], |f| w[1].min(f.start));
                    (start < end && self.heads.get(start)).then_some(Range { start, end, root: r.root })
                })
            })
            .collect();
        funcs.extend(pieces);
        funcs
    }
}
