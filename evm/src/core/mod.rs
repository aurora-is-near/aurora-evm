//! Core layer for EVM.

#[cfg(not(feature = "std"))]
pub mod prelude {
    pub use alloc::{borrow::Cow, rc::Rc, vec, vec::Vec};
}
#[cfg(feature = "std")]
pub mod prelude {
    pub use std::{borrow::Cow, rc::Rc, vec::Vec};
}

mod code_analysis;
mod error;
mod eval;
mod external;
mod memory;
mod opcode;
mod stack;
pub mod utils;
mod valids;

pub use error::{Capture, ExitError, ExitFatal, ExitReason, ExitRevert, ExitSucceed, Trap};
pub use external::ExternalOperation;
pub use memory::Memory;
pub use opcode::Opcode;
pub use stack::Stack;
pub use valids::Valids;

use crate::utils::U256_ZERO;
use code_analysis::AnalyzedCode;
pub(crate) use code_analysis::JumpDestCache;
use core::ops::Range;
use eval::{eval, Control};
use prelude::*;
use primitive_types::{H160, U256};
use utils::USIZE_MAX;

/// Core execution layer for EVM.
pub struct Machine {
    /// Program data.
    data: Rc<Vec<u8>>,
    /// Program code.
    code: Rc<Vec<u8>>,
    /// Program counter.
    position: Result<usize, ExitReason>,
    /// Return value.
    return_range: Range<U256>,
    /// Code validity maps.
    valids: Rc<Valids>,
    /// Memory.
    memory: Memory,
    /// Stack.
    stack: Stack,
}

/// EVM interpreter handler.
pub trait InterpreterHandler {
    /// Called for a fetched instruction before its execution. `pc` is the byte
    /// offset of that instruction. A host running the core directly supplies
    /// fork gating and pricing here; the core does not select a fork.
    /// Use `pc` and `opcode`, not [`Machine::position`] or [`Machine::inspect`]:
    /// the interpreter keeps its cursor locally while running core instructions.
    ///
    /// # Errors
    /// Return an error to reject this instruction without executing it.
    fn before_bytecode(
        &mut self,
        opcode: Opcode,
        pc: usize,
        machine: &Machine,
        address: &H160,
    ) -> Result<(), ExitError>;

    /// Reports each fetched opcode's core result, including a failure from
    /// `before_bytecode`. A trap hands the opcode to the host for execution.
    #[cfg(feature = "tracing")]
    fn after_bytecode(&mut self, result: &Result<(), Capture<ExitReason, Trap>>, machine: &Machine);
}

impl Machine {
    /// Reference of machine stack.
    #[must_use]
    pub const fn stack(&self) -> &Stack {
        &self.stack
    }
    /// Mutable reference of machine stack.
    pub const fn stack_mut(&mut self) -> &mut Stack {
        &mut self.stack
    }
    /// Reference of machine memory.
    #[must_use]
    pub const fn memory(&self) -> &Memory {
        &self.memory
    }
    /// Mutable reference of machine memory.
    pub const fn memory_mut(&mut self) -> &mut Memory {
        &mut self.memory
    }
    /// Return a reference of the program counter.
    #[must_use]
    pub const fn position(&self) -> &Result<usize, ExitReason> {
        &self.position
    }

    /// Create a new machine with given code and data.
    #[must_use]
    pub fn new(
        code: Rc<Vec<u8>>,
        data: Rc<Vec<u8>>,
        stack_limit: usize,
        memory_limit: usize,
    ) -> Self {
        Self::from_analyzed(AnalyzedCode::new(code), data, stack_limit, memory_limit)
    }

    /// Analyse this frame's code eagerly, reusing its map if the same allocation is cached.
    pub(crate) fn with_cached_code(
        code: Rc<Vec<u8>>,
        data: Rc<Vec<u8>>,
        stack_limit: usize,
        memory_limit: usize,
        cache: &mut JumpDestCache,
    ) -> Self {
        Self::from_analyzed(cache.analyze(code), data, stack_limit, memory_limit)
    }

    fn from_analyzed(
        analyzed: AnalyzedCode,
        data: Rc<Vec<u8>>,
        stack_limit: usize,
        memory_limit: usize,
    ) -> Self {
        let (code, valids) = analyzed.into_parts();
        Self {
            data,
            code,
            position: Ok(0),
            return_range: U256_ZERO..U256_ZERO,
            valids,
            memory: Memory::new(memory_limit),
            stack: Stack::new(stack_limit),
        }
    }

    /// Explicit exit of the machine. Further step will return error.
    pub fn exit(&mut self, reason: ExitReason) {
        self.position = Err(reason);
    }

    /// Inspect the machine's next opcode and current stack.
    #[must_use]
    pub fn inspect(&self) -> Option<(Opcode, &Stack)> {
        let Ok(position) = self.position else {
            return None;
        };
        self.code.get(position).map(|v| (Opcode(*v), &self.stack))
    }

    /// Copy and get the return value of the machine, if any.
    #[must_use]
    pub fn return_value(&self) -> Vec<u8> {
        if self.return_range.start > USIZE_MAX {
            vec![0; (self.return_range.end - self.return_range.start).as_usize()]
        } else if self.return_range.end > USIZE_MAX {
            let mut ret = self.memory.get(
                self.return_range.start.as_usize(),
                usize::MAX - self.return_range.start.as_usize(),
            );

            let new_len = (self.return_range.end - self.return_range.start).as_usize();
            if ret.len() < new_len {
                ret.resize(new_len, 0);
            }
            ret
        } else {
            self.memory.get(
                self.return_range.start.as_usize(),
                (self.return_range.end - self.return_range.start).as_usize(),
            )
        }
    }

    /// Step the machine, executing until exit or trap.
    ///
    /// # Errors
    /// Return `Capture<ExitReason, Trap>`
    #[inline]
    pub fn step<H: InterpreterHandler>(
        &mut self,
        handler: &mut H,
        address: &H160,
    ) -> Result<(), Capture<ExitReason, Trap>> {
        let position = *self
            .position
            .as_ref()
            .map_err(|reason| Capture::Exit(reason.clone()))?;
        match eval(self, position, handler, address) {
            Control::Exit(e) => {
                self.position = Err(e.clone());
                Err(Capture::Exit(e))
            }
            Control::Trap(opcode) => Err(Capture::Trap(opcode)),
            Control::Continue(_) | Control::Jump(_) => Ok(()),
        }
    }
}
