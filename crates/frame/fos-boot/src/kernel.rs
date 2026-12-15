//! Allocation-free staging of the self-contained ELF64 subset in docs/spec/boot.md.
//! This validates layout only. Authentication, placement and page protection
//! belong to the caller. No address in the file is treated as a pointer.

const PAGE: usize = fos_frame_mm::PAGE as usize;
pub const MAX_IMAGE_BYTES: usize = fos_frame_mm::WINDOW as usize;
const MAX_HEADERS: usize = 64;
const ELF_HEADER: usize = 64;
const PROGRAM_HEADER: usize = 56;

type Result<T> = core::result::Result<T, &'static str>;

fn field<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N]> {
    bytes
        .get(at..)
        .and_then(|rest| rest.first_chunk())
        .copied()
        .ok_or("elf_truncated")
}

fn size(bytes: &[u8], at: usize) -> Result<usize> {
    usize::try_from(u64::from_le_bytes(field(bytes, at)?)).map_err(|_| "elf_size")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Architecture {
    X86_64,
    Aarch64,
}

impl Architecture {
    /// For host inspection only. A booting guest must supply its own ISA to parse.
    pub fn detect(bytes: &[u8]) -> Result<Self> {
        match u16::from_le_bytes(field(bytes, 18)?) {
            62 => Ok(Self::X86_64),
            183 => Ok(Self::Aarch64),
            _ => Err("elf_machine"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permissions {
    Read,
    ReadExecute,
    ReadWrite,
}

#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    /// Offset relative to the eventual load base, before page rounding.
    pub offset: usize,
    pub memory_size: usize,
    pub permissions: Permissions,
    data: &'a [u8],
}

pub struct KernelImage<'a> {
    segments: [Segment<'a>; MAX_HEADERS],
    count: usize,
    span: usize,
    alignment: usize,
    entry: usize,
}

impl<'a> KernelImage<'a> {
    pub fn parse(bytes: &'a [u8], arch: Architecture) -> Result<Self> {
        if bytes.len() > MAX_IMAGE_BYTES
            || !bytes.starts_with(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0")
            || u16::from_le_bytes(field(bytes, 16)?) != 3
            || Architecture::detect(bytes)? != arch
            || u32::from_le_bytes(field(bytes, 20)?) != 1
            || u32::from_le_bytes(field(bytes, 48)?) != 0
            || usize::from(u16::from_le_bytes(field(bytes, 52)?)) != ELF_HEADER
            || usize::from(u16::from_le_bytes(field(bytes, 54)?)) != PROGRAM_HEADER
        {
            return Err("elf_header");
        }
        let table = size(bytes, 32)?;
        let count = usize::from(u16::from_le_bytes(field(bytes, 56)?));
        if !(1..=MAX_HEADERS).contains(&count) || table < ELF_HEADER || !table.is_multiple_of(8) {
            return Err("elf_table");
        }
        let table_end = table
            .checked_add(count * PROGRAM_HEADER)
            .ok_or("elf_table")?;
        let headers = bytes.get(table..table_end).ok_or("elf_table")?;
        let entry = size(bytes, 24)?;
        let width = match arch {
            Architecture::X86_64 => 1,
            Architecture::Aarch64 => 4,
        };
        if !entry.is_multiple_of(width) || entry >= MAX_IMAGE_BYTES {
            return Err("elf_entry");
        }
        let mut image = Self {
            segments: [Segment {
                offset: 0,
                memory_size: 0,
                permissions: Permissions::Read,
                data: &[],
            }; MAX_HEADERS],
            count: 0,
            span: 0,
            alignment: PAGE,
            entry,
        };
        let mut phdr = false;
        let mut stack = false;
        let mut executable_entry = false;
        // The slice is exactly count * PROGRAM_HEADER bytes.
        for header in headers.as_chunks::<PROGRAM_HEADER>().0 {
            let kind = u32::from_le_bytes(field(header, 0)?);
            if kind == 0 {
                continue;
            }
            let flags = u32::from_le_bytes(field(header, 4)?);
            let file = size(header, 8)?;
            let offset = size(header, 16)?;
            let file_size = size(header, 32)?;
            let memory_size = size(header, 40)?;
            let align = size(header, 48)?;
            match kind {
                1 => (),
                // PT_PHDR must describe the actual table in the first mapping.
                6 if !phdr
                    && image.count == 0
                    && flags == 4
                    && file == table
                    && offset == table
                    && file_size == headers.len()
                    && memory_size == file_size =>
                {
                    phdr = true;
                    continue;
                }
                // PT_GNU_STACK never supplies a mapping or executable bytes.
                0x6474_e551 if !stack && matches!(flags, 4 | 6) && file_size == 0 => {
                    stack = true;
                    continue;
                }
                _ => return Err("elf_program_type"),
            }
            let permissions = match flags {
                4 => Permissions::Read,
                5 => Permissions::ReadExecute,
                6 => Permissions::ReadWrite,
                _ => return Err("elf_permissions"),
            };
            if !(PAGE..=MAX_IMAGE_BYTES).contains(&align)
                || !align.is_power_of_two()
                || file % align != offset % align
            {
                return Err("elf_alignment");
            }
            if image.count == 0 && (offset != 0 || (phdr && (file != 0 || file_size < table_end))) {
                return Err("elf_base");
            }
            // span is already rounded up, so adjacent segments cannot share a page.
            if offset < image.span || memory_size == 0 || file_size > memory_size {
                return Err("elf_segment");
            }
            let end = offset
                .checked_add(memory_size)
                .and_then(|n| n.checked_next_multiple_of(PAGE))
                .filter(|&n| n <= MAX_IMAGE_BYTES)
                .ok_or("elf_span")?;
            let data = bytes
                .get(file..)
                .and_then(|rest| rest.get(..file_size))
                .ok_or("elf_data")?;
            if permissions == Permissions::ReadExecute
                && entry >= offset
                && entry + width <= offset + file_size
            {
                // The file range is bounded above. Check the source bytes even
                // when a later segment maps header bytes at a different VA.
                let source = file + (entry - offset);
                executable_entry =
                    source >= ELF_HEADER && (source + width <= table || source >= table_end);
            }
            image.segments[image.count] = Segment {
                offset,
                memory_size,
                permissions,
                data,
            };
            image.count += 1;
            image.span = end;
            image.alignment = image.alignment.max(align);
        }
        if !executable_entry {
            return Err("elf_entry");
        }
        Ok(image)
    }

    pub fn segments(&self) -> &[Segment<'a>] {
        &self.segments[..self.count]
    }

    pub fn entry_offset(&self) -> usize {
        self.entry
    }

    pub fn span(&self) -> usize {
        self.span
    }

    pub fn required_alignment(&self) -> usize {
        self.alignment
    }

    /// Stage bytes without installing mappings. The caller owns all span
    /// bytes, including holes, and must leave holes unmapped at handoff.
    pub fn stage(&self, destination: &mut [u8]) -> Result<()> {
        let out = destination.get_mut(..self.span).ok_or("elf_destination")?;
        out.fill(0);
        for segment in self.segments() {
            // parse proved data.len() <= memory_size and offset + memory_size <= span.
            out[segment.offset..segment.offset + segment.data.len()].copy_from_slice(segment.data);
        }
        Ok(())
    }
}
