//! Minimal endpoint state machine. No network or device control enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    PendingAuthorization,
    Negotiating,
    Active,
    Suspended,
    Closing,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    pub from: SessionState,
    pub to: SessionState,
}

impl SessionState {
    pub fn transition(self, to: SessionState) -> Result<Self, InvalidTransition> {
        use SessionState::*;
        let allowed = matches!(
            (self, to),
            (Idle, PendingAuthorization)
                | (PendingAuthorization, Negotiating)
                | (PendingAuthorization, Closing)
                | (Negotiating, Active)
                | (Negotiating, Closing)
                | (Active, Suspended)
                | (Active, Closing)
                | (Suspended, Active)
                | (Suspended, Closing)
                | (Closing, Closed)
        );
        if allowed {
            Ok(to)
        } else {
            Err(InvalidTransition { from: self, to })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_session() {
        let state = SessionState::Idle;
        let state = state
            .transition(SessionState::PendingAuthorization)
            .unwrap();
        let state = state.transition(SessionState::Negotiating).unwrap();
        let state = state.transition(SessionState::Active).unwrap();
        let state = state.transition(SessionState::Closing).unwrap();
        assert_eq!(
            state.transition(SessionState::Closed),
            Ok(SessionState::Closed)
        );
    }

    #[test]
    fn denies_skipping_authorization() {
        assert!(SessionState::Idle.transition(SessionState::Active).is_err());
        assert!(SessionState::PendingAuthorization
            .transition(SessionState::Active)
            .is_err());
        assert!(SessionState::Closed
            .transition(SessionState::Active)
            .is_err());
    }
}
