// SPDX-License-Identifier: Apache-2.0
//! The conversions and the checks of the arguments of a call.

use super::*;

/// A create that is refused because the NRI plugins were shown another
/// container is an `InvalidState` with the cause the CRI frontend asks
/// them again by; a refusal of the policy is an `InvalidArgument`.
#[test]
fn a_changed_draft_is_an_invalid_state_with_its_cause() {
    use crate::api::ops::container::{container_state, container_status};
    use velarx_core::services::ContainerError;
    let failed = |e: ContainerError| {
        let (status, state, cause) = (container_status(&e), container_state(&e), e.cause());
        let op = crate::api::ops::Error::new(status, e.to_string())
            .with_state(state)
            .with_cause(cause);
        api_error(container_failure(op), ErrorKind::Container)
    };
    match failed(ContainerError::NriDraftChanged("changed".into())) {
        EngineError::InvalidState { cause, .. } => {
            assert_eq!(cause, velarx_proto::nri::DRAFT_CHANGED)
        }
        e => panic!("{e:?}"),
    }
    match failed(ContainerError::InvalidArgument(
        "NRI plugin 10-a: no".into(),
    )) {
        EngineError::InvalidArgument { message, .. } => assert!(message.contains("10-a")),
        e => panic!("{e:?}"),
    }
}

/// A start of the service manager (`ContainerStart`, `PodRun` with
/// `service`) goes by the records: digests given to it are refused, not
/// dropped.
#[test]
fn a_start_of_the_service_manager_takes_no_digest() {
    use velarx_core::services::StartCheck;
    let digests = vec![format!("sha256:{}", "a".repeat(64))];
    let e = start_check(digests.clone(), Some(true), None).unwrap_err();
    assert!(e.message().contains("it takes none"), "{e:?}");
    assert!(matches!(
        start_check(Vec::new(), Some(true), None),
        Ok(StartCheck::Engine)
    ));
    assert!(matches!(
        start_check(digests, None, None),
        Ok(StartCheck::User { option: true, .. })
    ));
}

#[test]
fn filters_are_bounded() {
    let many = vec![Filter::default(); MAX_FILTERS + 1];
    assert!(matches!(
        filters_of(many),
        Err(EngineError::InvalidArgument { .. })
    ));
    let ok = filters_of(vec![Filter {
        key: "label".into(),
        values: vec!["a".into()],
    }])
    .unwrap();
    assert_eq!(ok.get("label"), ["a".to_string()]);
}

#[test]
fn a_filter_given_twice_is_refused() {
    // (the first would be the only one some of the calls read)
    let pod = |values: &[&str]| Filter {
        key: "pod".into(),
        values: values.iter().map(|v| v.to_string()).collect(),
    };
    let e = filters_of(vec![pod(&[]), pod(&["web"])]).unwrap_err();
    assert!(matches!(e, EngineError::InvalidArgument { .. }), "{e:?}");
    assert!(e.message().contains("pod"), "{e:?}");
}
