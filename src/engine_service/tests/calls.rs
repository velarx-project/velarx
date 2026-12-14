// SPDX-License-Identifier: Apache-2.0
//! The service over a socket: the calls and their answers.

use super::*;

/// The work of a call that waits stops when the call is dropped (its
/// client closed the connection), and that of one that changes
/// something goes on.
#[tokio::test]
async fn a_call_that_waits_stops_with_its_client() {
    struct Tell(Option<tokio::sync::oneshot::Sender<()>>);
    impl Drop for Tell {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (started, running) = tokio::sync::oneshot::channel();
    let call = engine.api_cancelled(ErrorKind::None, |_| async move {
        let _tell = Tell(Some(tx));
        let _ = started.send(());
        std::future::pending::<crate::api::podman::error::ApiResult<()>>().await
    });
    running.await.unwrap();
    drop(call);
    // (the task was aborted: its guard went)
    assert_eq!(rx.await, Ok(()));
    // the other kind of call is not stopped
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let (started, running) = tokio::sync::oneshot::channel();
    let call = engine.api(ErrorKind::None, |_| async move {
        let _tell = Tell(Some(tx));
        let _ = started.send(());
        std::future::pending::<crate::api::podman::error::ApiResult<()>>().await
    });
    running.await.unwrap();
    drop(call);
    tokio::task::yield_now().await;
    assert!(rx.try_recv().is_err());
}

/// A stream is a pipe: what the engine emits arrives, nothing times it
/// out while idle, and it ends (the task, and the engine's busy mark)
/// when the reader closes its end, with nothing written to notice it.
#[tokio::test]
async fn a_stream_ends_when_its_reader_goes_away() {
    use tokio::io::AsyncBufReadExt;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let activity = Activity::new(activation::Limits::default());
    engine.holds.served_by(&activity);
    let (reply, mut fds) = with_fds(engine.open_stream(false, move |w| async move {
        let mut out = JsonLines::new(w);
        let mut n = 0;
        while out.send(&serde_json::json!({"n": n})).await {
            n += 1;
            // (idle: only the end of the reader stops it)
            let idle = tokio::time::sleep(std::time::Duration::from_secs(3600));
            if out.while_there(idle).await.is_none() {
                return;
            }
        }
    }));
    assert_eq!(reply.unwrap(), Stream { tty: false });
    assert_eq!(activity.active(), 1, "a stream keeps the engine busy");
    let read = tokio::net::unix::pipe::Receiver::from_owned_fd(fds.remove(0)).unwrap();
    let mut lines = tokio::io::BufReader::new(read);
    let mut line = String::new();
    lines.read_line(&mut line).await.unwrap();
    assert_eq!(line, "{\"n\":0}\n");
    // (it waits an hour for the next: the reader leaves)
    drop(lines);
    tokio::time::timeout(std::time::Duration::from_secs(5), activity.wait_idle())
        .await
        .expect("the stream outlived its reader");
}

/// The future that serves a connection is small: a call holds the
/// handle of the work it spawned, not the work (see [`Engine::run`]).
/// With the work in it, it was 83 kB in a debug build, and the frames of
/// the dispatch overflowed the 2 MiB stack of the service thread.
#[tokio::test]
async fn the_future_of_a_connection_is_small() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let (a, _b) = tokio::net::UnixStream::pair().unwrap();
    let stream = zlink::tokio::unix::Stream::try_from(a).unwrap();
    let server = zlink::Server::new(zlink::ReadyListener::new(stream), engine);
    let served = server.run();
    let size = std::mem::size_of_val(&served);
    assert!(
        size < 16 * 1024,
        "the future of a connection is {size} bytes"
    );
}

/// The runtime directory the engine makes is private, so the engine's
/// socket can be bound next to the API's after any command made it.
#[tokio::test]
async fn the_runtime_directory_is_private_for_the_engine_socket() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let _engine = engine_in(dir.path()).await;
    let run = dir.path().join("run");
    let mode = std::fs::metadata(&run).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let bound = activation::connect_or_bind(&run.join("engine.sock")).unwrap();
    assert!(bound.is_err(), "nothing served it: bound here");
}

/// A frontend's calls against the service on a socket: the version is
/// checked, the lists of an empty store are empty, a bad filter is an
/// error as podman's, and more filters than allowed are refused.
/// A method without parameters is called with `"parameters": {}` or
/// without them, as is one whose parameters are all optional (varlink
/// allows both, clients in other languages send either); a call that
/// does not match its method is answered `InvalidParameter`, not cut.
#[tokio::test]
async fn a_call_is_taken_with_either_form_of_no_parameters() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            serve(&socket, engine);
            let answers = tokio::task::spawn_blocking(move || {
                use std::io::{BufRead, Write};
                let calls = [
                    r#"{"method":"org.velarx.Engine.GetInfo","parameters":{}}"#,
                    r#"{"method":"org.velarx.Engine.GetInfo"}"#,
                    r#"{"method":"org.velarx.Engine.PodMetricsList","more":true}"#,
                    r#"{"method":"org.velarx.Engine.PodMetricsList","parameters":{},"more":true}"#,
                    r#"{"method":"org.velarx.Engine.ContainerInspect","parameters":{"name":3}}"#,
                ];
                calls
                    .iter()
                    .map(|call| {
                        let mut conn = std::os::unix::net::UnixStream::connect(&socket).unwrap();
                        conn.write_all(call.as_bytes()).unwrap();
                        conn.write_all(b"\0").unwrap();
                        let mut answer = Vec::new();
                        std::io::BufReader::new(conn)
                            .read_until(0, &mut answer)
                            .unwrap();
                        answer.pop();
                        serde_json::from_slice::<Value>(&answer).unwrap()
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap();
            for answer in &answers[..2] {
                assert_eq!(answer["parameters"]["name"], "velarx", "{answer}");
            }
            for answer in &answers[2..4] {
                assert!(answer.get("error").is_none(), "{answer}");
            }
            assert_eq!(
                answers[4]["error"], "org.varlink.service.InvalidParameter",
                "{}",
                answers[4]
            );
        })
        .await;
}

/// The engine tries a pull that fails on the way again as the spec says
/// (no client does): a fetcher that drops every connection
/// is asked the same number of times at each try, and `count` more
/// times with `retry`.
#[tokio::test]
async fn a_pull_that_fails_on_the_way_is_tried_again_by_the_engine() {
    let dir = tempfile::tempdir().unwrap();
    // (a fetcher that notes it was started and leaves: every
    // connection to it is dropped)
    let (fetcher, started) = (dir.path().join("fetcher"), dir.path().join("started"));
    velarx_base::testing::write_script(&fetcher, &format!("echo >> {}\nexit 0", started.display()));
    let engine = engine_with(dir.path(), |c| c.pull.registry_path = Some(fetcher)).await;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            serve(&socket, engine);
            let connections =
                || std::fs::read_to_string(&started).map_or(0, |text| text.lines().count());
            let mut conn = connect_checked(&socket).await.expect("the version matches");
            let mut asked = Vec::new();
            for count in [0, 2] {
                let before = connections();
                let spec = PullSpec {
                    source: "registry.invalid/app:v1".into(),
                    tls_verify: false,
                    retry: Retry {
                        count,
                        delay_ms: Some(0),
                    },
                    ..Default::default()
                };
                let reply = conn.image_pull(spec, None, Vec::new()).await.unwrap();
                assert!(reply.is_err(), "{reply:?}");
                asked.push(connections() - before);
            }
            assert!(asked[0] > 0, "{asked:?}");
            assert_eq!(asked[1], 3 * asked[0], "tries: {asked:?}");
        })
        .await;
}

#[tokio::test]
async fn the_service_answers_a_frontend_over_a_socket() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            serve(&socket, engine);
            let mut conn = connect_checked(&socket).await.expect("the version matches");
            let info = conn.get_info().await.unwrap().unwrap();
            assert_eq!((info.interface, info.name.as_str()), (PROTO, "velarx"));
            conn.ping().await.unwrap().unwrap();
            // a connection of its own is not shared with this one
            let mut other = connect::connect(&socket).await.unwrap();
            other.ping().await.unwrap().unwrap();

            // the files of an artifact are regular files open for
            // reading: not a pipe, nor a descriptor of a path
            {
                let (pipe, _writer) = rustix::pipe::pipe().unwrap();
                let file = dir.path().join("f");
                std::fs::write(&file, b"x").unwrap();
                let path = rustix::fs::open(
                    &file,
                    rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .unwrap();
                for fd in [pipe, path] {
                    let spec = ManifestArtifactSpec {
                        titles: vec!["f".into()],
                        ..Default::default()
                    };
                    match conn
                        .manifest_add_artifact("l", spec, true, None, vec![fd])
                        .await
                        .unwrap()
                    {
                        Err(EngineError::InvalidArgument { message, .. }) => assert!(
                            message.contains("not a regular file open for reading"),
                            "{message}"
                        ),
                        other => panic!("{other:?}"),
                    }
                }
            }

            {
                use futures::StreamExt;
                for manifest_lists in [true, false] {
                    let replies: Vec<_> = conn
                        .image_list(vec![], false, manifest_lists)
                        .await
                        .unwrap()
                        .collect()
                        .await;
                    let [one] = replies.as_slice() else {
                        panic!("{replies:?}");
                    };
                    assert_eq!(one.as_ref().unwrap().as_ref().unwrap().image, None);
                }
                let replies: Vec<_> = conn
                    .image_list(
                        vec![Filter {
                            key: "nonsense".into(),
                            values: vec!["x".into()],
                        }],
                        false,
                        true,
                    )
                    .await
                    .unwrap()
                    .collect()
                    .await;
                match replies.into_iter().next().unwrap().unwrap() {
                    Err(EngineError::InvalidArgument { message, .. }) => {
                        assert!(message.contains("invalid image filter"), "{message}");
                    }
                    other => panic!("{other:?}"),
                }
            }
            {
                use futures::StreamExt;
                let replies: Vec<_> = conn
                    .container_list(
                        vec![Filter::default(); MAX_FILTERS + 1],
                        false,
                        false,
                        false,
                        -1,
                    )
                    .await
                    .unwrap()
                    .collect()
                    .await;
                assert!(matches!(
                    replies.into_iter().next().unwrap().unwrap(),
                    Err(EngineError::InvalidArgument { .. })
                ));
            }

            // the records of the CRI: empty lists, a name for what is not there
            // (a list is one reply without a record when it is empty)
            {
                use futures::StreamExt;
                let replies: Vec<_> = conn
                    .container_list(vec![], true, false, false, -1)
                    .await
                    .unwrap()
                    .collect()
                    .await;
                assert_eq!(replies.len(), 1);
                let only = replies.into_iter().next().unwrap().unwrap().unwrap();
                assert_eq!(only.container, None);
            }
            let listed = connect::records(conn.pod_list(vec![]).await.unwrap(), Some)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(listed, [PodListed { pod: None }], "PodList");
            let listed = connect::records(
                conn.image_list(vec![], false, true).await.unwrap(),
                Some,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(listed, [ImageListed { image: None }], "ImageList");
            let listed = connect::records(
                conn.container_list(vec![], true, false, false, -1)
                    .await
                    .unwrap(),
                Some,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(listed, [ContainerListed { container: None }], "ContainerList");
            let listed = connect::records(
                conn.container_stats(vec![], false, false, false, None)
                    .await
                    .unwrap(),
                Some,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(listed, [StatsListed { stats: None }]);
            let listed = connect::records(
                conn.metric_descriptor_list().await.unwrap(),
                Some,
            )
            .await
            .unwrap()
            .unwrap();
            assert!(listed.len() > 3 && listed.iter().all(|d| d.descriptor.is_some()));
            // (a list is asked for with more)
            let call = zlink::Call::new(serde_json::json!({
                "method": "org.velarx.Engine.PodList",
                "parameters": {"filters": []}
            }));
            conn.send_call(&call, Vec::new()).await.unwrap();
            let (reply, _) = conn
                .receive_reply::<serde_json::Value, EngineError>()
                .await
                .unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })), "{reply:?}");
            // (the binary of the engine is the one installed)
            let reply = conn.restart(None).await.unwrap().unwrap();
            assert!(!reply.restarted);
            let reply = conn.container_inspect("nosuch", false).await.unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchContainer { .. })), "{reply:?}");
            let reply = conn.pod_inspect("nosuch").await.unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchPod { .. })), "{reply:?}");
            let reply = conn.image_inspect("nosuch").await.unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchImage { .. })), "{reply:?}");
            // (a reference refused before the lookup is its own condition, with
            // podman's status; a name that holds its words is an image that is not there)
            let reply = conn.image_inspect("Upper/Case").await.unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidReference { .. })), "{reply:?}");
            let reply = conn
                .image_inspect("localhost/repository-name-must-be-lowercase")
                .await
                .unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchImage { .. })), "{reply:?}");
            // (a container named so is a container that is not there)
            let reply = conn.container_inspect("no such container", false).await.unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchContainer { .. })), "{reply:?}");
            let spec = VolumeSpec {
                name: "not/a/volume".into(),
                ..Default::default()
            };
            let reply = conn.volume_create(&spec, false).await.unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidName { .. })), "{reply:?}");
            let reply = conn
                .exec_create("nosuch", ExecSpec::default())
                .await
                .unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchContainer { .. })), "{reply:?}");
            let reply = conn.exec_inspect("nosuch").await.unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchExecSession { .. })), "{reply:?}");
            let reply = conn.cni_status("nosuch").await.unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })), "{reply:?}");
            let info = conn.runtime_inspect().await.unwrap().unwrap();
            assert_eq!(info.name, "velarx");
            assert!(!info.api_version.is_empty());
            let usage = conn.storage_inspect().await.unwrap().unwrap();
            assert!(!usage.mountpoint.is_empty());
            // a spec is JSON in a pipe, and what is not a spec is refused
            let junk = b"{\"image\": 1}".to_vec();
            let read = connect::filled_pipe(junk).unwrap();
            let reply = conn.container_create(0, vec![read]).await.unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })), "{reply:?}");
            let spec = serde_json::to_vec(&velarx_proto::request::CreateContainerRequest {
                name: Some("c".into()),
                image: "localhost/nosuch:1".into(),
                ..Default::default()
            })
            .unwrap();
            let read = connect::filled_pipe(spec).unwrap();
            let reply = conn.container_create(0, vec![read]).await.unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchImage { .. })), "{reply:?}");
            // an answer no build asked for; one that is not credentials
            // (what it held is not repeated)
            let answer = b"{\"r.io\": {\"username\": \"u\", \"password\": \"p\"}}".to_vec();
            let file = velarx_base::sealed::sealed_memory(&answer).unwrap();
            let reply = conn.image_build_answer("1", 0, vec![file]).await.unwrap();
            assert!(matches!(reply, Err(EngineError::NoSuchObject { .. })), "{reply:?}");
            let answer = b"{\"r.io\": \"hunter2\"}".to_vec();
            let file = velarx_base::sealed::sealed_memory(&answer).unwrap();
            let reply = conn.image_build_answer("1", 0, vec![file]).await.unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })), "{reply:?}");
            assert!(!format!("{reply:?}").contains("hunter2"), "{reply:?}");

            // a build context that is a directory: it carries no sections,
            // no spec that names another place for it; one that is a
            // regular file is neither a directory nor a pipe
            let dir = rustix::fs::open(
                ".",
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            let body = serde_json::to_vec(&velarx_proto::buildspec::BuildSpec::default()).unwrap();
            let (reply, _) = conn
                .image_build(
                    0,
                    Some(1),
                    true,
                    None,
                    vec![connect::filled_pipe(body.clone()).unwrap(), dir.try_clone().unwrap()],
                )
                .await
                .unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })), "{reply:?}");
            let named = serde_json::to_vec(&velarx_proto::buildspec::BuildSpec {
                local_dir: Some("/".into()),
                ..Default::default()
            })
            .unwrap();
            let (reply, _) = conn
                .image_build(
                    0,
                    Some(1),
                    false,
                    None,
                    vec![connect::filled_pipe(named).unwrap(), dir],
                )
                .await
                .unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })), "{reply:?}");
            let file = std::fs::File::open("/dev/null").unwrap();
            let (reply, _) = conn
                .image_build(
                    0,
                    Some(1),
                    false,
                    None,
                    vec![connect::filled_pipe(body).unwrap(), file.into()],
                )
                .await
                .unwrap();
            assert!(reply.is_err(), "{reply:?}");

            // a wait of what is not there; events that end; a pull that
            // fails, with more and without
            for (interval, refused) in [(-1, "InvalidArgument"), (0, "NoSuchContainer")] {
                let replies = conn
                    .container_wait("nosuch", vec![], interval)
                    .await
                    .unwrap();
                let mut replies = std::pin::pin!(replies);
                let reply = futures::StreamExt::next(&mut replies).await.unwrap().unwrap();
                assert!(
                    format!("{reply:?}").starts_with(&format!("Err({refused}")),
                    "{reply:?}"
                );
            }
            let listed = connect::records(
                conn.event_list(vec![], None, None, false).await.unwrap(),
                Some,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(listed.last(), Some(&EventListed { event: None }));
            let nonsense = Filter {
                key: "nonsense".into(),
                values: vec![],
            };
            let listed = connect::records(
                conn.event_list(vec![nonsense], None, None, false)
                    .await
                    .unwrap(),
                Some,
            )
            .await
            .unwrap();
            assert!(matches!(listed, Err(EngineError::InvalidArgument { .. })), "{listed:?}");
            // a filter that is not one of a prune, or has a value it cannot take, is
            // refused, with no value too
            for (key, values) in [
                ("nonsense", vec![]),
                ("nonsense", vec!["x".into()]),
                ("dangling", vec!["x".into()]),
                ("dangling", vec!["true".into(), "false".into()]),
            ] {
                let nonsense = Filter {
                    key: key.into(),
                    values,
                };
                let pruned = connect::records(
                    conn.image_prune(true, vec![nonsense]).await.unwrap(),
                    Some,
                )
                .await
                .unwrap();
                assert!(matches!(pruned, Err(EngineError::InvalidArgument { .. })), "{pruned:?}");
            }
            let spec = PullSpec {
                source: "not a reference!".into(),
                ..Default::default()
            };
            let reply = conn.image_pull(spec, None, Vec::new()).await.unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })), "{reply:?}");
            let spec = PullSpec {
                source: "not a reference!".into(),
                ..Default::default()
            };
            let listed = connect::records(
                conn.image_pull_progress(spec, None, Vec::new())
                    .await
                    .unwrap(),
                Some,
            )
            .await
            .unwrap();
            assert!(matches!(listed, Err(EngineError::InvalidArgument { .. })), "{listed:?}");

            // a checkpoint writes in the empty regular file it carries, or
            // the frames in the pipe
            let flags = CheckpointFlags::default();
            let reply = conn
                .container_checkpoint("nosuch", flags.clone(), Some(0), vec![])
                .await
                .unwrap();
            assert!(matches!(reply, Err(EngineError::InvalidArgument { .. })));
            let (_read, write) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            let reply = conn
                .container_checkpoint("nosuch", flags.clone(), Some(0), vec![write])
                .await
                .unwrap();
            assert!(
                matches!(reply, Err(EngineError::NoSuchContainer { .. })),
                "a pipe is the frames of a download: {reply:?}"
            );
            let directory = std::fs::File::open("/").unwrap();
            let reply = conn
                .container_checkpoint("nosuch", flags.clone(), Some(0), vec![directory.into()])
                .await
                .unwrap();
            assert!(
                matches!(&reply, Err(EngineError::InvalidArgument { message, .. }) if message.contains("regular file")),
                "{reply:?}"
            );
            let reply = conn
                .container_checkpoint("nosuch", flags.clone(), None, vec![])
                .await
                .unwrap();
            assert!(
                // (rootless: CRIU needs root, which is said first)
                matches!(reply, Err(EngineError::NoSuchContainer { .. }) | Err(EngineError::NotSupported { .. })),
                "in place: {reply:?}"
            );
            let dir = tempfile::tempdir().unwrap();
            let named = dir.path().join("a.tar");
            std::fs::write(&named, b"x").unwrap();
            let full = std::fs::OpenOptions::new().write(true).open(&named).unwrap();
            let reply = conn
                .container_checkpoint("nosuch", flags.clone(), Some(0), vec![full.into()])
                .await
                .unwrap();
            assert!(
                matches!(&reply, Err(EngineError::InvalidArgument { message, .. }) if message.contains("not empty")),
                "{reply:?}"
            );
            std::fs::write(&named, b"").unwrap();
            let read_only = std::fs::File::open(&named).unwrap();
            let reply = conn
                .container_checkpoint("nosuch", flags.clone(), Some(0), vec![read_only.into()])
                .await
                .unwrap();
            assert!(
                matches!(&reply, Err(EngineError::InvalidArgument { message, .. }) if message.contains("for writing")),
                "{reply:?}"
            );
            let empty = std::fs::OpenOptions::new().write(true).open(&named).unwrap();
            let reply = conn
                .container_checkpoint("nosuch", flags, Some(0), vec![empty.into()])
                .await
                .unwrap();
            assert!(
                matches!(reply, Err(EngineError::NoSuchContainer { .. })),
                "{reply:?}"
            );
        })
        .await;
}

/// `ContainerWait` called with `more`: a first reply once the wait is
/// armed, then the condition met; the wait of a caller that closed the
/// connection ends, and its subscriptions with it.
#[tokio::test]
async fn a_wait_is_armed_then_met_and_ends_with_its_caller() {
    use velarx_proto::wait::WaitCondition as W;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_in(dir.path()).await;
    let state = engine.state.clone();
    velarx_db::testing::insert_container(
        &state.db,
        &velarx_db::ContainerRecord {
            name: Some("waited".into()),
            config: serde_json::to_string(&velarx_runtime::container::ContainerConfig {
                id: "c1".into(),
                ..Default::default()
            })
            .unwrap(),
            ..velarx_db::testing::container("c1", "i")
        },
    )
    .await;
    #[derive(serde::Serialize, Debug)]
    struct Parameters {
        name: &'static str,
        conditions: Vec<W>,
        interval_ns: i64,
    }
    #[derive(serde::Serialize, Debug)]
    struct MethodCall {
        method: &'static str,
        parameters: Parameters,
    }
    let call = |conditions| {
        zlink::Call::new(MethodCall {
            method: "org.velarx.Engine.ContainerWait",
            parameters: Parameters {
                name: "waited",
                conditions,
                interval_ns: 0,
            },
        })
        .set_more(true)
    };
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let socket = dir.path().join("engine.sock");
            serve(&socket, engine);
            let mut conn = connect_checked(&socket).await.unwrap();
            conn.send_call(&call(vec![W::NextExit]), vec![])
                .await
                .unwrap();
            let (armed, _) = conn
                .read_mut()
                .receive_reply::<Waited, EngineError>()
                .await
                .unwrap();
            let armed = armed.unwrap();
            assert_eq!(armed.continues(), Some(true));
            assert_eq!(armed.into_parameters(), Some(Waited::default()));
            // (another process records the run that follows)
            state
                .db
                .update_container_state(
                    "c1",
                    RecordState::Exited,
                    None,
                    Some("2026-01-01T00:00:01Z".into()),
                    Some("2026-01-01T00:00:02Z".into()),
                    Some(7),
                )
                .await
                .unwrap();
            let (met, _) = conn
                .read_mut()
                .receive_reply::<Waited, EngineError>()
                .await
                .unwrap();
            let met = met.unwrap();
            assert_eq!(met.continues(), Some(false));
            assert_eq!(
                met.into_parameters(),
                Some(Waited {
                    status_code: Some(7),
                    condition: Some(W::NextExit),
                })
            );

            // a caller that closes the connection ends the wait and its
            // subscriptions
            let mut conn = connect_checked(&socket).await.unwrap();
            conn.send_call(&call(vec![W::Removed]), vec![])
                .await
                .unwrap();
            let (armed, _) = conn
                .read_mut()
                .receive_reply::<Waited, EngineError>()
                .await
                .unwrap();
            assert_eq!(armed.unwrap().continues(), Some(true));
            assert_eq!(state.podman.change_watchers(), 1);
            drop(conn);
            state.podman.unwatched().await;
            let mut conn = connect_checked(&socket).await.unwrap();
            conn.ping().await.unwrap().unwrap();
        })
        .await;
}

/// The engine of this process is not served to the users the check
/// refuses: a rootless engine trusts its own user and root.
#[test]
fn the_peers_of_a_rootless_engine_are_its_user_and_root() {
    if velarx_base::ids::rootful().unwrap() {
        return;
    }
    let trusted = trusted().unwrap();
    let me = rustix::process::geteuid().as_raw();
    assert!(trusted(me) && trusted(0));
    assert!(!trusted(me + 1));
}
