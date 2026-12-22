//! Aurora Ethereum Virtual Machine implementation

#![forbid(unsafe_code, unused_variables)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(not(feature = "std"))]
pub mod prelude {
    pub use alloc::{
        boxed::Box,
        collections::{BTreeMap, BTreeSet, btree_map::Entry},
        rc::Rc,
        vec::Vec,
    };
    pub use core::cell::RefCell;
}
#[cfg(feature = "std")]
pub mod prelude {

    pub use std::{
        cell::RefCell,
        collections::{BTreeMap, BTreeSet, btree_map::Entry},
        rc::Rc,
        vec::Vec,
    };
}

pub use core::*;
pub use runtime::*;

#[cfg(feature = "tracing")]
pub mod tracing;

#[cfg(feature = "tracing")]
macro_rules! event {
    ($x:expr) => {{
        use $crate::tracing::Event::*;
        $crate::tracing::with(|listener| listener.event($x));
    }};
}

#[cfg(not(feature = "tracing"))]
macro_rules! event {
    ($x:expr) => {{}};
}

pub mod backend;
pub mod core;
pub mod executor;
pub mod gasometer;
mod macros;
pub mod maybe_borrowed;
pub mod runtime;

#[test]
fn executor_event_skips_its_payload_without_a_listener() {
    let gas = ::core::cell::Cell::new(7);
    let () = event!(FrameGasSettled {
        gas_limit: gas.take(),
        gas_left: 0,
    });

    assert_eq!(gas.get(), 7);
}
