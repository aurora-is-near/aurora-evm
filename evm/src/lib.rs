//! Aurora Ethereum Virtual Machine implementation

#![forbid(unsafe_code, unused_variables)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

/// Shared imports available with and without the `std` feature.
pub mod prelude {
    pub use alloc::{
        boxed::Box,
        collections::{btree_map::Entry, BTreeMap, BTreeSet},
        rc::Rc,
        vec::Vec,
    };
    pub use core::cell::RefCell;
}

pub use core::*;
pub use runtime::*;

#[cfg(feature = "tracing")]
pub mod tracing;

#[cfg(feature = "tracing")]
macro_rules! event {
    ($x:expr) => {
        use crate::tracing::Event::*;
        crate::tracing::with(|listener| listener.event($x));
    };
}

#[cfg(not(feature = "tracing"))]
macro_rules! event {
    ($x:expr) => {};
}

pub mod backend;
pub mod core;
pub mod executor;
pub mod gasometer;
mod macros;
pub mod maybe_borrowed;
pub mod runtime;
