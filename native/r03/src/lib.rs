#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod boot_contract;
pub mod dma_domains;
pub mod dmar_policy;
pub mod driver_lifecycle;
pub mod elf;
pub mod fs;
pub mod image_manifest;
pub mod irq_routes;
pub mod net;
pub mod protocol;
pub mod vtd_queue;
pub mod vibe_review;
pub mod vibe_lease;
#[cfg(test)]
mod tests;
