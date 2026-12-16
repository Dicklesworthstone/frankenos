//! The same bounded, allocation-free decoder runs in the EFI loader and LAB.09.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod boot_info;
pub mod cold;
pub mod esp;
pub mod kernel;
pub mod memory_map;
pub mod nucleus;
mod release;
