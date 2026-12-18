/// Operations reported to the host for external cost accounting.
pub enum ExternalOperation {
    /// Account existence check during CALL or SELFDESTRUCT pricing.
    IsEmpty,
}
