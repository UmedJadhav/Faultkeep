//! Behavioral tests for the bounded synchronous actor.

use faultkeep_runtime_kernel::actor::{ActorConfigError, ActorId, ActorSendError, MailboxConfig};

#[test]
fn actor_configuration_rejects_missing_identity_or_control_capacity() {
    assert_eq!(ActorId::new(0), Err(ActorConfigError::ZeroActorId));
    assert_eq!(ActorId::new(7).unwrap().get(), 7);
    assert_eq!(
        MailboxConfig::new(1, 0),
        Err(ActorConfigError::ZeroControlCapacity)
    );
    assert_eq!(MailboxConfig::new(0, 1).unwrap().user_capacity, 0);
}

#[test]
fn admission_errors_return_owned_messages() {
    assert_eq!(
        ActorSendError::Full(String::from("full")).into_inner(),
        "full"
    );
    assert_eq!(
        ActorSendError::Closed(String::from("closed")).into_inner(),
        "closed"
    );
    assert_eq!(
        ActorSendError::Expired(String::from("expired")).into_inner(),
        "expired"
    );
}
