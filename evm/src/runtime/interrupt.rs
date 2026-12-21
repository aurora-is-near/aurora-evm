use super::{Handler, Runtime};

/// The host operation and a borrow of the suspended parent.
///
/// Consume this value before completing the parent via
/// [`Runtime::finish_call`] or [`Runtime::finish_create`].
/// Dropping the borrow alone neither settles the child state nor pushes its result.
pub enum Resolve<'a, H: Handler> {
    /// Create interrupt resolution.
    Create(H::CreateInterrupt, ResolveCreate<'a>),
    /// Call interrupt resolution.
    Call(H::CallInterrupt, ResolveCall<'a>),
}

/// Keeps the parent borrowed until the host is ready to call [`Runtime::finish_create`].
pub struct ResolveCreate<'a> {
    _runtime: &'a mut Runtime,
}

impl<'a> ResolveCreate<'a> {
    pub(crate) const fn new(runtime: &'a mut Runtime) -> Self {
        Self { _runtime: runtime }
    }
}

/// Keeps the parent borrowed until the host is ready to call [`Runtime::finish_call`].
pub struct ResolveCall<'a> {
    _runtime: &'a mut Runtime,
}

impl<'a> ResolveCall<'a> {
    pub(crate) const fn new(runtime: &'a mut Runtime) -> Self {
        Self { _runtime: runtime }
    }
}
