// SPDX-License-Identifier: Apache-2.0
//! The conversions between the types of the engine, of the wire and of the API
//! (and the errors of the API as the errors of the service).

use super::*;

/// The events of a request as the records of the interface, to the
/// replies of `EventList`.
pub(super) struct EventRecords(pub(super) tokio::sync::mpsc::Sender<EventRecord>);

impl podman::events::EventOut for EventRecords {
    async fn send(&mut self, ev: &podman::events::Event) -> bool {
        self.0.send(ev.record()).await.is_ok()
    }

    async fn while_there<T>(&self, f: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            v = f => Some(v),
            () = self.0.closed() => None,
        }
    }
}

/// A line of the logs of a pod as the interface has it.
pub(super) fn pod_log_line(e: velarx_wire::wire::PodLogEntry) -> PodLogLine {
    PodLogLine {
        container_name: e.container_name,
        container_id: e.container_id,
        container_index: i64::try_from(e.container_index).unwrap_or(i64::MAX),
        containers: i64::try_from(e.containers).unwrap_or(i64::MAX),
        time_ns: velarx_proto::time::parse_rfc3339(&e.timestamp).unwrap_or(0),
        stream: e.stream,
        message: e.message,
    }
}

/// The options of a checkpoint, of the flags of a call.
pub(super) fn checkpoint_options(flags: CheckpointFlags) -> velarx_wire::wire::CheckpointOptions {
    velarx_wire::wire::CheckpointOptions {
        leave_running: flags.leave_running,
        create_image: flags.create_image,
        tcp_established: flags.tcp_established,
        file_locks: flags.file_locks,
        export: None,
        compress: flags.compress.map(|c| c.word().to_string()),
        ignore_rootfs: flags.ignore_rootfs,
        ignore_volumes: flags.ignore_volumes,
        keep: flags.keep,
        print_stats: flags.print_stats,
        pre_checkpoint: flags.pre_checkpoint,
        with_previous: flags.with_previous,
    }
}

/// What a restore answers, of podman's report.
pub(super) fn restored(r: velarx_proto::workload::RestoreReport) -> Restored {
    Restored {
        id: r.id,
        runtime_restore_duration: Some(r.runtime_restore_duration),
        criu_statistics: r.criu_statistics,
    }
}

/// The options of a restore, of the flags of a call.
pub(super) fn restore_options(flags: RestoreFlags) -> velarx_wire::wire::RestoreOptions {
    velarx_wire::wire::RestoreOptions {
        import_previous: None,
        tcp_established: flags.tcp_established,
        tcp_close: flags.tcp_close,
        file_locks: flags.file_locks,
        keep: flags.keep,
        import: None,
        name: flags.name.filter(|n| !n.is_empty()),
        ignore_rootfs: flags.ignore_rootfs,
        ignore_static_ip: flags.ignore_static_ip,
        ignore_static_mac: flags.ignore_static_mac,
        pod: flags.pod,
        publish: flags.publish,
        print_stats: flags.print_stats,
        verify_image: flags.verify_image,
    }
}

/// The request of the command line an `ArtifactAdd` is.
pub(super) fn artifact_add_request(spec: ArtifactAddSpec) -> crate::client::ArtifactAdd {
    crate::client::ArtifactAdd {
        name: spec.name,
        file_name: spec.file_name,
        append: spec.append,
        replace: spec.replace,
        artifact_type: spec.artifact_type,
        file_type: spec.file_type,
        annotations: key_value_words(spec.annotations),
        digest: spec.digest,
    }
}

/// The most labels or options of a call.
pub(super) const MAX_PAIRS: usize = 1024;

pub(super) fn map_of<M: FromIterator<(String, String)>>(
    map: BTreeMap<String, String>,
) -> Result<M, EngineError> {
    if map.len() > MAX_PAIRS {
        return Err(EngineError::invalid(format!(
            "at most {MAX_PAIRS} labels or options in a call"
        )));
    }
    Ok(map.into_iter().collect())
}

/// `KEY=VALUE` of each entry of a map.
pub(super) fn key_value_words(map: BTreeMap<String, String>) -> Vec<String> {
    map.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
}

/// The error of an operation of the podman shaping, by the name of its
/// condition.
pub(crate) fn api_error(mut e: ApiError, kind: ErrorKind) -> EngineError {
    let shown = e.kind_or(kind);
    let state = e.is_invalid_state();
    let condition = e.condition();
    let not_lazy = e.take_not_lazy();
    let transfer = e.take_transfer();
    let (status, cause, message) = e.finish(kind);
    if let Some((image, layers)) = not_lazy {
        let layers = layers
            .into_iter()
            .map(|l| NotLazyLayer {
                index: l.index,
                digest: l.digest,
                media_type: l.media_type,
                reason: l.reason,
            })
            .collect();
        return EngineError::ImageNotLazy {
            cause,
            message,
            image,
            layers,
        };
    }
    if let Some((party, object, transient)) = transfer {
        return match condition {
            Some(Condition::InvalidContent) => EngineError::InvalidContent {
                cause,
                message,
                party,
                object,
            },
            _ => EngineError::SourceUnavailable {
                cause,
                message,
                party,
                transient,
            },
        };
    }
    match condition {
        Some(c) => EngineError::of(c, cause, message),
        None => named(status.as_u16(), state, shown, cause, message),
    }
}

/// The condition the status of an operation (chosen for podman's API, as
/// the operations still are) names, about an object of `kind`; a 409 is
/// of the state of the object with `state`, else of a name that is taken.
pub(super) fn named(
    status: u16,
    state: bool,
    kind: ErrorKind,
    cause: String,
    message: String,
) -> EngineError {
    let missing = match kind {
        ErrorKind::Container => Condition::NoSuchContainer,
        ErrorKind::Image => Condition::NoSuchImage,
        ErrorKind::Pod => Condition::NoSuchPod,
        ErrorKind::Network => Condition::NoSuchNetwork,
        ErrorKind::Volume => Condition::NoSuchVolume,
        ErrorKind::Secret => Condition::NoSuchSecret,
        ErrorKind::Exec => Condition::NoSuchExecSession,
        ErrorKind::Artifact | ErrorKind::None => Condition::NoSuchObject,
    };
    EngineError::from_status(status, state, missing, cause, message)
}

/// The error of an operation of the command line about an object of
/// `kind`, by the name of its condition.
pub(super) fn op_error(kind: ErrorKind, e: crate::api::ops::Error) -> EngineError {
    match e.condition {
        Some(c) => EngineError::of(c, String::new(), e.message),
        None => named(e.status.as_u16(), e.state, kind, String::new(), e.message),
    }
}

pub(super) fn filters_of(filters: Vec<Filter>) -> Result<Filters, EngineError> {
    if filters.len() > MAX_FILTERS {
        return Err(EngineError::invalid(format!(
            "at most {MAX_FILTERS} filters in a call"
        )));
    }
    // (a map of the keys: a call that reads one entry of a key would ignore
    // the others)
    for (i, f) in filters.iter().enumerate() {
        if filters[..i].iter().any(|o| o.key == f.key) {
            return Err(EngineError::invalid(format!(
                "the filter {} is given twice",
                f.key
            )));
        }
    }
    Ok(Filters(
        filters.into_iter().map(|f| (f.key, f.values)).collect(),
    ))
}

/// The reply of a secret: its data, when it has it, as a sealed memory file
/// that goes with the reply.
pub(super) fn secret_reply(
    mut secret: SecretRecord,
) -> Result<(SecretInspected, Vec<OwnedFd>), EngineError> {
    let Some(data) = secret.data.take() else {
        return Ok((SecretInspected { secret, data: None }, Vec::new()));
    };
    let data = zeroize::Zeroizing::new(data);
    let file = velarx_base::sealed::sealed_memory(&data)
        .map_err(|e| EngineError::failed(format!("cannot pass the data of the secret: {e}")))?;
    Ok((
        SecretInspected {
            secret,
            data: Some(0),
        },
        vec![file],
    ))
}

/// What a failed create (or preview) of a container is to the interface.
pub(super) fn container_failure(e: crate::api::ops::Error) -> ApiError {
    match (e.no_such, e.condition, e.cause) {
        // (the CRI tells a missing image from a container)
        (Some(kind), _, _) => ApiError::no_such(kind, e.message),
        (None, Some(c), _) => ApiError::new(e.status.as_u16(), e.message).with_condition(c),
        // (a cause: what the caller tells this one from the others by)
        (None, None, Some(cause)) => ApiError::invalid_state(e.message).with_cause(cause),
        (None, None, None) => ApiError::new(e.status.as_u16(), e.message),
    }
}
