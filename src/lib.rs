//! rmshred — robust `rm -rf` for Linux and Windows with secret shredding.
//!
//! Phase 1 (`platform::analyze`) builds a [`model::Plan`] without changing
//! anything; phase 2 (`platform::execute`) carries it out after confirmation.

#![deny(unsafe_code)]

pub mod cli;
pub mod config;
pub mod elevate;
pub mod model;
pub mod options;
pub mod overwrite;
pub mod platform;
pub mod policy;
pub mod preview;
pub mod protect;
pub mod report;
pub mod secrets;
pub mod storage;
pub mod summary;
pub mod ui;
pub mod vcs;
