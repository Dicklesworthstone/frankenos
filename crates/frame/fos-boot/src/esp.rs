//! Read-only FAT16 lookup on the EFI System Partition (`fos-23osp`, STO.02).
//!
//! Once firmware is gone, the boot path finds a file on its ESP through a
//! `blockd` volume and maps a byte range of it to the volume blocks that hold
//! it. Only FAT16 with 512-byte sectors is read, the layout the image builder
//! and the lab write. Every field is bounded before it is followed: a cluster
//! must lie in the data area, and no walk takes more steps than the volume has
//! clusters, so a looping chain ends.

/// The only sector size read.
pub const SECTOR: usize = 512;

/// Why a lookup failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspError {
    /// The boot sector does not describe FAT16 with 512-byte sectors inside the volume.
    Layout,
    /// A directory on the path, or the file, is not there.
    Missing,
    /// A cluster chain leaves the data area, ends early or loops.
    Chain,
    /// A block read was refused.
    Read,
}

/// Reads one volume block.
pub type ReadBlock<'a> = &'a mut dyn FnMut(u64, &mut [u8; SECTOR]) -> Result<(), EspError>;

/// A file's directory entry: its first cluster and size in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspFile {
    pub first_cluster: u16,
    pub size: u32,
}

/// The geometry of a FAT16 volume, in volume blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fat16 {
    fat_start: u64,
    root_start: u64,
    root_sectors: u64,
    data_start: u64,
    cluster_sectors: u64,
    clusters: u32,
}

fn u16_at(b: &[u8; SECTOR], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

impl Fat16 {
    /// Checks the boot sector at volume block 0 against a volume of `volume_blocks`.
    pub fn parse(boot: &[u8; SECTOR], volume_blocks: u64) -> Result<Self, EspError> {
        let cluster_sectors = boot[13];
        let reserved = u64::from(u16_at(boot, 14));
        let fats = u64::from(boot[16]);
        let root_entries = u64::from(u16_at(boot, 17));
        let fat_sectors = u64::from(u16_at(boot, 22));
        let total = match u16_at(boot, 19) {
            0 => u64::from(u32::from_le_bytes([boot[32], boot[33], boot[34], boot[35]])),
            n => u64::from(n),
        };
        if usize::from(u16_at(boot, 11)) != SECTOR
            || !cluster_sectors.is_power_of_two()
            || reserved == 0
            || fats == 0
            || root_entries == 0
            || !root_entries.is_multiple_of(16)
            || boot[510..] != [0x55, 0xAA]
            || total > volume_blocks
        {
            return Err(EspError::Layout);
        }
        let root_start = reserved + fats * fat_sectors;
        let root_sectors = root_entries / 16;
        let data_start = root_start + root_sectors;
        let clusters =
            total.checked_sub(data_start).ok_or(EspError::Layout)? / u64::from(cluster_sectors);
        // FAT16 by count, and a FAT (so not an empty one) with an entry for every cluster.
        if !(4085..=65524).contains(&clusters) || fat_sectors * (SECTOR as u64 / 2) < clusters + 2 {
            return Err(EspError::Layout);
        }
        Ok(Self {
            fat_start: reserved,
            root_start,
            root_sectors,
            data_start,
            cluster_sectors: u64::from(cluster_sectors),
            clusters: clusters as u32,
        })
    }

    fn cluster_block(&self, cluster: u16) -> u64 {
        self.data_start + u64::from(cluster - 2) * self.cluster_sectors
    }

    fn data_cluster(&self, cluster: u16) -> Result<u16, EspError> {
        if (2..self.clusters + 2).contains(&u32::from(cluster)) {
            Ok(cluster)
        } else {
            Err(EspError::Chain)
        }
    }

    /// The cluster after `cluster`, or `None` at the end of the chain.
    fn next(&self, cluster: u16, read: ReadBlock<'_>) -> Result<Option<u16>, EspError> {
        let at = usize::from(cluster) * 2;
        let mut block = [0; SECTOR];
        read(self.fat_start + (at / SECTOR) as u64, &mut block)?;
        match u16_at(&block, at % SECTOR) {
            0xFFF8..=0xFFFF => Ok(None),
            next => self.data_cluster(next).map(Some),
        }
    }

    /// Finds `path`, 8.3 names padded as stored, from the root directory: each
    /// name but the last must be a directory and the last must be a file.
    pub fn find(&self, path: &[[u8; 11]], read: ReadBlock<'_>) -> Result<EspFile, EspError> {
        let mut dir = None;
        for (depth, name) in path.iter().enumerate() {
            let want_dir = depth + 1 < path.len();
            let found = self.scan(dir, name, read)?;
            if found.0 != want_dir {
                return Err(EspError::Missing);
            }
            if want_dir {
                dir = Some(self.data_cluster(found.1.first_cluster)?);
            } else {
                return Ok(found.1);
            }
        }
        Err(EspError::Missing)
    }

    /// Looks for `name` in the root (`None`) or the directory at a cluster.
    fn scan(
        &self,
        dir: Option<u16>,
        name: &[u8; 11],
        read: ReadBlock<'_>,
    ) -> Result<(bool, EspFile), EspError> {
        let mut cluster = dir;
        let mut steps = 0;
        loop {
            let (start, count) = match cluster {
                None => (self.root_start, self.root_sectors),
                Some(c) => (self.cluster_block(c), self.cluster_sectors),
            };
            for block in start..start + count {
                let mut sector = [0; SECTOR];
                read(block, &mut sector)?;
                // A deleted entry starts with 0xE5, which no 8.3 name looked for does.
                for entry in sector.as_chunks::<32>().0 {
                    match (entry[0], entry[11]) {
                        (0, _) => return Err(EspError::Missing),
                        // Long-name parts (0x0F) and the volume label both carry 0x08.
                        (_, attr) if attr & 0x08 != 0 => continue,
                        (_, attr) if entry[..11] == name[..] => {
                            let file = EspFile {
                                first_cluster: u16::from_le_bytes([entry[26], entry[27]]),
                                size: u32::from_le_bytes([
                                    entry[28], entry[29], entry[30], entry[31],
                                ]),
                            };
                            return Ok((attr & 0x10 != 0, file));
                        }
                        _ => {}
                    }
                }
            }
            let Some(c) = cluster else {
                return Err(EspError::Missing);
            };
            steps += 1;
            if steps > self.clusters {
                return Err(EspError::Chain);
            }
            match self.next(c, read)? {
                Some(next) => cluster = Some(next),
                None => return Err(EspError::Missing),
            }
        }
    }

    /// The volume blocks holding bytes `offset..offset + 512 * out.len()` of
    /// `file`, which must lie inside it and start on a sector.
    pub fn blocks(
        &self,
        file: EspFile,
        offset: u32,
        out: &mut [u64],
        read: ReadBlock<'_>,
    ) -> Result<(), EspError> {
        let len = (out.len() * SECTOR) as u64;
        if !(offset as usize).is_multiple_of(SECTOR)
            || u64::from(offset) + len > u64::from(file.size)
        {
            return Err(EspError::Missing);
        }
        if out.is_empty() {
            return Ok(());
        }
        let first = u64::from(offset) / SECTOR as u64;
        let mut cluster = self.data_cluster(file.first_cluster)?;
        let mut index = 0;
        let mut steps = 0;
        for (i, block) in out.iter_mut().enumerate() {
            let sector = first + i as u64;
            while index < sector / self.cluster_sectors {
                steps += 1;
                if steps > self.clusters {
                    return Err(EspError::Chain);
                }
                cluster = self.next(cluster, read)?.ok_or(EspError::Chain)?;
                index += 1;
            }
            *block = self.cluster_block(cluster) + sector % self.cluster_sectors;
        }
        Ok(())
    }
}
