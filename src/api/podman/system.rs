// SPDX-License-Identifier: Apache-2.0
//! The engine as a whole as records: what it is and runs on, what the
//! store uses, the prune of what is not in use, the check and the
//! collection of the store, the login to a registry.

use super::call::{check_prune_until, filter_args, Filters};
use super::convert;
use super::error::{ApiError, ApiResult};
use super::images::image_id;
use crate::api::AppState;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use velarx_db::{ContainerRecord, RecordState};
use velarx_proto::system::{
    CgroupManager, CheckReport, CheckSpec, ContainerUsage, CpuUtilization, DiskUsageRecord,
    GcReport, HostRecord, HostTool, ImageUsage, OciRuntimeRecord, PrunedVolume, RuntimePath,
    StoreRecord, StoreUsage, SubnetPool, SystemPruneReport, SystemRecord, SystemdRecord,
    VersionRecord, VolumeUsage,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The string of a file of the host, off the async threads: the file is
/// small but the read is synchronous.
async fn proc_string(path: &'static str) -> String {
    tokio::fs::read_to_string(path)
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// The strings of files of the host, all of them in one turn of the
/// blocking pool (a file that cannot be read is empty).
async fn proc_strings(paths: &[&'static str]) -> Vec<String> {
    let paths = paths.to_vec();
    tokio::task::spawn_blocking(move || {
        paths
            .iter()
            .map(|p| {
                std::fs::read_to_string(p)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

/// The values of the `/proc` files the host record is filled from
/// (`hostname`, `/proc/stat`, `meminfo`, `uptime`, the ID maps) read in one
/// turn of the blocking pool.
struct Proc {
    hostname: String,
    stat: String,
    meminfo: String,
    uptime: String,
    uid_map: String,
    gid_map: String,
}

impl Proc {
    /// Every file the host record looks at.
    async fn read() -> Self {
        const FILES: &[&str] = &[
            "/proc/sys/kernel/hostname",
            "/proc/stat",
            "/proc/meminfo",
            "/proc/uptime",
            "/proc/self/uid_map",
            "/proc/self/gid_map",
        ];
        let mut read = proc_strings(FILES).await;
        let mut read = read.drain(..);
        let mut next = || read.next().unwrap_or_default();
        Proc {
            hostname: next(),
            stat: next(),
            meminfo: next(),
            uptime: next(),
            uid_map: next(),
            gid_map: next(),
        }
    }

    /// podman's `cpuUtilization`: the shares of the CPU time since the boot
    /// (`/proc/stat`), in percent with two decimals.
    fn cpu_utilization(&self) -> CpuUtilization {
        cpu_utilization_of(&self.stat)
    }

    /// Bytes of a `/proc/meminfo` entry.
    fn meminfo(&self, key: &str) -> u64 {
        meminfo_of(&self.meminfo, key)
    }

    /// How long the host has run, in nanoseconds.
    fn uptime_ns(&self) -> i64 {
        let secs: f64 = self
            .uptime
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        (secs * 1e9) as i64
    }
}

fn cpu_utilization_of(stat: &str) -> CpuUtilization {
    let v: Vec<f64> = stat
        .lines()
        .find_map(|l| l.strip_prefix("cpu "))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|n| n.parse().ok())
        .collect();
    // user nice system idle iowait irq softirq steal
    let total: f64 = v.iter().take(8).sum();
    let share = |n: f64| {
        if total > 0.0 {
            (n / total * 10000.0).round() / 100.0
        } else {
            0.0
        }
    };
    let at = |i: usize| v.get(i).copied().unwrap_or(0.0);
    CpuUtilization {
        user_percent: share(at(0) + at(1)),
        system_percent: share(at(2) + at(5) + at(6)),
        idle_percent: share(at(3) + at(4)),
    }
}

/// What `/etc/os-release` (else `/usr/lib/os-release`) says of the host:
/// its `ID`, `VERSION_ID` and `PRETTY_NAME`, empty when the file or the key
/// is not there.
async fn os_release() -> (String, String, String) {
    let files = proc_strings(&["/etc/os-release", "/usr/lib/os-release"]).await;
    let text = files
        .into_iter()
        .find(|t| !t.is_empty())
        .unwrap_or_default();
    (
        os_release_value(&text, "ID"),
        os_release_value(&text, "VERSION_ID"),
        os_release_value(&text, "PRETTY_NAME"),
    )
}

/// The value of `key` in the text of an os-release file: the last
/// assignment, with the quotes of the shell taken off.
fn os_release_value(text: &str, key: &str) -> String {
    text.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim_matches(['"', '\'']).to_string())
        .unwrap_or_default()
}

fn meminfo_of(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|l| {
            let rest = l.strip_prefix(key)?.strip_prefix(':')?;
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
        .map_or(0, |kb| kb * 1024)
}

fn cpus() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// The platforms of the binfmt_misc handlers of QEMU the host has
/// (podman's `emulatedArchitectures`), in one turn of the blocking pool:
/// a directory walk with a read in it.
async fn emulated_architectures() -> Vec<String> {
    tokio::task::spawn_blocking(emulated_architectures_sync)
        .await
        .unwrap_or_default()
}

fn emulated_architectures_sync() -> Vec<String> {
    const QEMU: &[(&str, &str)] = &[
        ("aarch64", "arm64"),
        ("aarch64_be", "arm64be"),
        ("arm", "arm"),
        ("i386", "386"),
        ("loongarch64", "loong64"),
        ("mips", "mips"),
        ("mips64", "mips64"),
        ("ppc", "ppc"),
        ("ppc64", "ppc64"),
        ("ppc64le", "ppc64le"),
        ("riscv32", "riscv32"),
        ("riscv64", "riscv64"),
        ("s390x", "s390x"),
        ("x86_64", "amd64"),
    ];
    let own = velarx_shape::system::go_arch(std::env::consts::ARCH);
    let mut out: Vec<String> = std::fs::read_dir("/proc/sys/fs/binfmt_misc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (_, go) = QEMU
                .iter()
                .find(|(q, _)| name.strip_prefix("qemu-") == Some(q))?;
            let text = std::fs::read_to_string(e.path()).ok()?;
            (text.lines().next() == Some("enabled") && *go != own).then(|| format!("linux/{go}"))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The ID mappings of the user namespace the engine runs in, rootless
/// (podman's `idMappings`); none for root.
fn id_mappings(map: &str) -> ApiResult<Vec<velarx_proto::pod::IdMapping>> {
    if !rootless()? {
        return Ok(Vec::new());
    }
    Ok(velarx_base::idmap::parse_proc_map(map)
        .iter()
        .map(|m| velarx_proto::pod::IdMapping {
            container_id: m.container_id,
            host_id: m.host_id,
            size: m.size,
        })
        .collect())
}

/// The bytes of the file system of `path`: its size and what is used.
fn space_of(path: &std::path::Path) -> (u64, u64) {
    match rustix::fs::statvfs(path) {
        Ok(st) => (
            st.f_blocks.saturating_mul(st.f_frsize),
            st.f_blocks
                .saturating_sub(st.f_bfree)
                .saturating_mul(st.f_frsize),
        ),
        Err(_) => (0, 0),
    }
}

/// The cgroup controllers the containers can have (podman's
/// `cgroupControllers`): those of the cgroup the engine makes them in, else
/// of the root cgroup (root) or of the user's manager (rootless), which
/// delegates them.
async fn cgroup_controllers(state: &AppState) -> ApiResult<Vec<String>> {
    let read = |path: String| async move {
        tokio::fs::read_to_string(path)
            .await
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<String>>()
    };
    Ok(match state.container_service.cgroup_manager.as_ref() {
        // the manager reads the cgroup tree itself, synchronously
        Some(m) => tokio::task::spawn_blocking({
            let m = m.clone();
            move || m.controllers()
        })
        .await
        .unwrap_or_default(),
        None => {
            let dir = if rootless()? {
                let uid = rustix::process::getuid().as_raw();
                format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service")
            } else {
                "/sys/fs/cgroup".to_string()
            };
            read(format!("{dir}/cgroup.controllers")).await
        }
    })
}

fn rootless() -> Result<bool, velarx_base::ids::IdsError> {
    velarx_runtime::userns::rootless::in_user_namespace()
}

/// When this binary was built: the build time it was given (RFC 3339),
/// else the time of the executable.
fn build_time() -> Option<chrono::DateTime<chrono::Utc>> {
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(velarx_base::buildinfo::time()) {
        return Some(t.with_timezone(&chrono::Utc));
    }
    let modified = std::env::current_exe()
        .ok()?
        .metadata()
        .ok()?
        .modified()
        .ok()?;
    Some(chrono::DateTime::<chrono::Utc>::from(modified))
}

/// The build of the engine.
pub(crate) async fn version_record() -> VersionRecord {
    VersionRecord {
        version: VERSION.to_string(),
        commit: velarx_base::buildinfo::commit().to_string(),
        built_ns: build_time()
            .and_then(|t| t.timestamp_nanos_opt())
            .unwrap_or(0),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel: proc_string("/proc/sys/kernel/osrelease").await,
    }
}

/// The containers by state and the images.
async fn counts(state: &AppState, store: &mut StoreRecord) -> ApiResult<()> {
    let list = state.db.list_containers(true).await?;
    store.containers = list.len() as u64;
    store.images = state.image_service.list().await?.len() as u64;
    for r in &list {
        match r.state {
            RecordState::Running => store.running += 1,
            RecordState::Paused => store.paused += 1,
            _ => store.stopped += 1,
        }
    }
    Ok(())
}

/// The `features` of the OCI runtime at `path` (the JSON of the runtime-spec
/// features): asked once by the runtime layer that decides on them too;
/// empty when it has none.
pub(crate) async fn runtime_features(path: &Path) -> String {
    let path = path.to_path_buf();
    // (the runtime is run and waited for: not on the executor)
    tokio::task::spawn_blocking(move || {
        velarx_runtime::container::runtime_features(&path).to_string()
    })
    .await
    .unwrap_or_default()
}

/// What the OCI runtime says of itself: its version line and its
/// `features` (the JSON of the runtime-spec features), asked once.
async fn runtime_details(state: &AppState) -> &'static (String, String) {
    static DETAILS: tokio::sync::OnceCell<(String, String)> = tokio::sync::OnceCell::const_new();
    let path = state
        .container_service
        .runtime()
        .runtime_path()
        .to_path_buf();
    DETAILS
        .get_or_init(|| async move {
            let run = |arg: &'static str| {
                let path = path.clone();
                async move {
                    let out = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        tokio::process::Command::new(&path).arg(arg).output(),
                    )
                    .await;
                    match out {
                        Ok(Ok(o)) if o.status.success() => {
                            String::from_utf8_lossy(&o.stdout).into_owned()
                        }
                        _ => String::new(),
                    }
                }
            };
            let version = run("--version")
                .await
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let features = runtime_features(&path).await;
            (version, features)
        })
        .await
}

/// An executable of the host: its path, the package it came from (rpm or
/// dpkg) and the first line of `--version`, asked once.
async fn host_tool(name: &'static str) -> HostTool {
    use std::sync::{LazyLock, Mutex};
    static TOOLS: LazyLock<Mutex<HashMap<&'static str, HostTool>>> = LazyLock::new(Mutex::default);
    if let Some(v) = TOOLS.lock().ok().and_then(|m| m.get(name).cloned()) {
        return v;
    }
    let path = std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(name))
                .find(|p| p.is_file())
        })
        .unwrap_or_default();
    let run = |cmd: &str, args: Vec<String>| {
        let cmd = cmd.to_string();
        async move {
            match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::process::Command::new(cmd).args(args).output(),
            )
            .await
            {
                Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                _ => String::new(),
            }
        }
    };
    let tool = match &path {
        Some(p) => {
            let p = p.to_string_lossy().to_string();
            let mut package = run("rpm", vec!["-qf".into(), p.clone()]).await;
            if package.is_empty() {
                package = run("dpkg", vec!["-S".into(), p.clone()]).await;
            }
            HostTool {
                version: run(&p, vec!["--version".into()]).await,
                path: p,
                package,
            }
        }
        None => HostTool::default(),
    };
    if let Ok(mut m) = TOOLS.lock() {
        m.insert(name, tool.clone());
    }
    tool
}

/// The inodes of the file system of `path` and those in use, none when it
/// cannot be asked.
pub(crate) fn inodes_of(path: &std::path::Path) -> (Option<u64>, Option<u64>) {
    match rustix::fs::statvfs(path) {
        Ok(st) => (
            Some(st.f_files),
            Some(st.f_files.saturating_sub(st.f_ffree)),
        ),
        Err(e) => {
            tracing::warn!("statvfs {}: {e}", path.display());
            (None, None)
        }
    }
}

/// What the engine is and what it runs on: `SystemInspect`.
pub(crate) async fn system_record(state: &AppState) -> ApiResult<SystemRecord> {
    let cfg = &state.config;
    let proc = Proc::read().await;
    let (distribution, distribution_version, distribution_name) = os_release().await;
    let driver = state.image_service.storage();
    let mut store = StoreRecord {
        storage_driver: cfg.store_kind().name().to_string(),
        graph_driver: driver.graph_name().to_string(),
        graph_status: driver
            .status()
            .map_err(|e| ApiError::internal(e.to_string()))?
            .into_iter()
            .collect(),
        config_file: match &cfg.source {
            Some(source) => source.clone(),
            None => velarx_config::DefaultDirs::current()?.config_file,
        }
        .to_string_lossy()
        .to_string(),
        graph_root: cfg.storage.root.to_string_lossy().to_string(),
        run_root: cfg.server.state_dir.to_string_lossy().to_string(),
        root_dir: cfg.server.root_dir.to_string_lossy().to_string(),
        volume_path: cfg
            .server
            .root_dir
            .join("volumes")
            .to_string_lossy()
            .to_string(),
        ..Default::default()
    };
    (store.graph_root_inodes, store.graph_root_inodes_used) = inodes_of(&cfg.storage.root);
    (store.graph_root_allocated, store.graph_root_used) = space_of(&cfg.storage.root);
    counts(state, &mut store).await?;
    let (rt_version, rt_features) = runtime_details(state).await;
    let rt_name = velarx_runtime::container::runtime_name();
    let rt_path = state
        .container_service
        .runtime()
        .runtime_path()
        .to_string_lossy()
        .to_string();
    // those of [runtimes] that are there
    let mut runtimes = Vec::new();
    for name in cfg.runtimes.keys() {
        if let Some(Ok(path)) = cfg.configured_runtime(name) {
            runtimes.push(RuntimePath {
                name: name.clone(),
                features: runtime_features(&path).await,
                path: path.to_string_lossy().to_string(),
            });
        }
    }
    let server = state.server_service.info().await?;
    let host = HostRecord {
        hostname: proc.hostname.clone(),
        distribution,
        distribution_version,
        distribution_name,
        cpus: cpus() as u64,
        mem_total: proc.meminfo("MemTotal"),
        mem_free: proc.meminfo("MemFree"),
        mem_available: proc.meminfo("MemAvailable"),
        swap_total: proc.meminfo("SwapTotal"),
        swap_free: proc.meminfo("SwapFree"),
        uptime_ns: proc.uptime_ns(),
        cgroup_manager: match cfg.server.cgroup_manager {
            velarx_config::CgroupDriver::Systemd => CgroupManager::Systemd,
            velarx_config::CgroupDriver::Cgroupfs => CgroupManager::Cgroupfs,
        },
        cgroup_version: 2,
        cgroup_controllers: cgroup_controllers(state).await?,
        cpu_utilization: proc.cpu_utilization(),
        emulated_architectures: emulated_architectures().await,
        uid_mappings: id_mappings(&proc.uid_map)?,
        gid_mappings: id_mappings(&proc.gid_map)?,
        rootless: rootless()?,
        selinux: velarx_runtime::container::selinux::enabled(),
        event_logger: state.podman.events.logger_name().to_string(),
        log_driver: cfg.containers.effective_log_driver().to_string(),
        monitor_path: velarx_base::spawn::binary().to_string_lossy().to_string(),
        engine_path: std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        cdi_spec_dirs: server.cdi.spec_dirs,
        cdi_devices: server.cdi.devices,
        cdi_errors: server.cdi.errors,
        pasta: host_tool("pasta").await,
        slirp4netns: host_tool("slirp4netns").await,
        oci_runtime: OciRuntimeRecord {
            name: rt_name,
            path: rt_path,
            package: host_tool("crun").await.package,
            version: rt_version.clone(),
            features: rt_features.clone(),
        },
        runtimes,
        fuse_passthrough: server.fuse_passthrough,
        userns: server.userns_support,
        systemd: server.systemd.map(|s| SystemdRecord {
            user_manager: s.user_manager,
            linger: s.linger,
            warning: s.warning.unwrap_or_default(),
        }),
    };
    Ok(SystemRecord {
        version: version_record().await,
        host,
        store,
        search_registries: state.image_service.search_registries(),
        subnet_pools: cfg
            .network
            .subnet_pools
            .iter()
            .map(|p| SubnetPool {
                base: p.base.clone(),
                size: u64::from(p.size),
            })
            .collect(),
    })
}

/// Size of the regular files under `path`, on its file system, without
/// following symbolic links (as containers/storage's directory.Size: the
/// entries of the directories count too).
pub(super) fn dir_usage(path: &std::path::Path) -> i64 {
    velarx_base::tree::usage(
        path,
        &velarx_base::tree::Measure {
            one_fs: true,
            listed_depth: Some(32),
            lenient: true,
        },
    )
    .map_or(0, |u| {
        i64::try_from(u.file_bytes.saturating_add(u.dir_bytes)).unwrap_or(i64::MAX)
    })
}

pub(crate) struct Df {
    containers: Vec<ContainerRecord>,
    images: Vec<(velarx_db::ImageRecord, i64, Vec<String>)>,
    volumes: Vec<velarx_core::services::Volume>,
    /// The layers of each image (by its id): digest and size, and the
    /// size of its own metadata (manifest, configuration).
    layers: HashMap<String, (i64, Vec<(String, i64)>)>,
    /// How many images have each layer (by its digest)
    layer_users: HashMap<String, usize>,
    /// What each container wrote (its upper directory), by its id.
    rw: HashMap<String, i64>,
    /// The ids of the images of read-only stores, which no removal frees.
    read_only: std::collections::HashSet<String>,
    /// The layers that an additional store has (an image of this store may
    /// be made of them too): no removal frees them either.
    elsewhere: std::collections::HashSet<String>,
    /// podman's state of each container (`exited`, not the record's
    /// `stopped`), by its id.
    states: HashMap<String, velarx_proto::workload::RunState>,
}

/// An image's metadata size and its layers: digest and size.
type ImageLayers = (i64, Vec<(String, i64)>);

/// How many images have each layer of `layers` (each image counts once).
fn count_layer_users(layers: &HashMap<String, ImageLayers>) -> HashMap<String, usize> {
    let mut users = HashMap::new();
    for (_, l) in layers.values() {
        for d in l
            .iter()
            .map(|(d, _)| d)
            .collect::<std::collections::HashSet<_>>()
        {
            *users.entry(d.clone()).or_insert(0) += 1;
        }
    }
    users
}

impl Df {
    /// The size of an image that no other image shares (podman's
    /// UniqueSize): its metadata and the layers only it has.
    fn unique_size(&self, id: &str) -> i64 {
        let Some((meta, layers)) = self.layers.get(id) else {
            return 0;
        };
        let shared = |digest: &str| self.layer_users.get(digest).is_some_and(|n| *n > 1);
        meta + layers
            .iter()
            .filter(|(d, _)| !shared(d))
            .map(|(_, n)| n)
            .sum::<i64>()
    }

    /// The size of all the images, a layer they share counted once
    /// (podman's ImagesSize, the "raw" size).
    fn images_size(&self) -> i64 {
        let mut seen = std::collections::HashSet::new();
        let mut total = 0;
        for (meta, layers) in self.layers.values() {
            total += meta;
            for (d, n) in layers {
                if seen.insert(d.clone()) {
                    total += n;
                }
            }
        }
        total
    }

    fn rw_size(&self, id: &str) -> i64 {
        self.rw.get(id).copied().unwrap_or(0)
    }
}

fn mounted_volumes(c: &ContainerRecord) -> Vec<String> {
    serde_json::from_str::<velarx_runtime::container::ContainerConfig>(&c.config)
        .map(|cfg| {
            cfg.mounts
                .iter()
                .filter(|m| m.mount_type.as_deref() == Some("volume") || m.volume.is_some())
                .map(|m| m.volume.clone().unwrap_or_else(|| m.source.clone()))
                .collect()
        })
        .unwrap_or_default()
}

async fn df_collect(state: &AppState) -> ApiResult<Df> {
    let mut containers = state.db.list_containers(true).await?;
    // (podman's: the oldest first)
    containers.sort_by_key(|c| convert::record_time_ns(&c.created_at));
    let mut states = HashMap::new();
    for c in &containers {
        states.insert(c.id.clone(), super::lifecycle::status(state, c).await.state);
    }
    let mut images = Vec::new();
    let mut by_image = HashMap::new();
    let mut read_only = std::collections::HashSet::new();
    let mut elsewhere = std::collections::HashSet::new();
    for rec in state.image_service.list().await? {
        if state.db.read_only_store_of(&rec.id).await.is_some() {
            read_only.insert(rec.id.clone());
        }
        // (an image removed since the list is left out)
        let Some(rows) = super::images::Rows::read(&state.db, &rec)
            .await
            .map_err(|e| ApiError::internal(format!("computing the disk usage: {}", e.message)))?
        else {
            continue;
        };
        let layers = rows.layers;
        let meta = i64::try_from(rec.metadata_size()).unwrap_or(i64::MAX);
        let mut size = meta;
        let mut sized = Vec::new();
        for l in &layers {
            if state.db.additional_root_of(&l.key).await.is_some() {
                elsewhere.insert(l.key.to_string());
            }
            let n = super::images::layer_size(l)?;
            size += n;
            sized.push((l.key.to_string(), n));
        }
        by_image.insert(rec.id.clone(), (meta, sized));
        let names = rows.names;
        images.push((rec, size, names));
    }
    let volumes = state.volume_service.list().await?;
    let mut rw = HashMap::new();
    for c in &containers {
        let upper = state.container_service.writable_paths(&c.id)?.upper;
        rw.insert(
            c.id.clone(),
            tokio::task::spawn_blocking(move || dir_usage(&upper))
                .await
                .map_err(|e| {
                    ApiError::internal(format!("computing the disk usage (a container): {e}"))
                })?,
        );
    }
    Ok(Df {
        containers,
        images,
        volumes,
        layer_users: count_layer_users(&by_image),
        layers: by_image,
        rw,
        read_only,
        elsewhere,
        states,
    })
}

fn container_name(c: &ContainerRecord) -> String {
    c.name
        .clone()
        .unwrap_or_else(|| c.id.chars().take(12).collect())
}

fn image_users(df: &Df, rec: &velarx_db::ImageRecord) -> usize {
    df.containers
        .iter()
        .filter(|c| c.image_id == rec.id)
        .count()
}

fn volume_links(df: &Df, name: &str) -> usize {
    df.containers
        .iter()
        .filter(|c| mounted_volumes(c).iter().any(|v| v == name))
        .count()
}

/// The command of a container as `df` lists it: its command, without the
/// entrypoint (podman's `ctr.Command()`).
fn command_of(c: &velarx_db::ContainerRecord) -> ApiResult<Vec<String>> {
    super::lifecycle::config_of(c)
        .map(|cfg| cfg.command)
        .map_err(|e| e.in_context(format!("container {}", c.id)))
}

impl Df {
    /// What removing the images no container uses frees: their metadata
    /// and the layers no used image has, each counted once.  An image of a
    /// read-only store is never removed: it is counted as a used one; nor
    /// is a layer that an additional store has.
    fn reclaimable_images(&self) -> i64 {
        let kept = |rec: &velarx_db::ImageRecord| {
            image_users(self, rec) > 0 || self.read_only.contains(&rec.id)
        };
        let mut keep = self.elsewhere.clone();
        for (rec, _, _) in &self.images {
            if kept(rec) {
                if let Some((_, layers)) = self.layers.get(&rec.id) {
                    keep.extend(layers.iter().map(|(d, _)| d.clone()));
                }
            }
        }
        let mut total = 0;
        for (rec, _, _) in &self.images {
            if kept(rec) {
                continue;
            }
            let Some((meta, layers)) = self.layers.get(&rec.id) else {
                continue;
            };
            total += meta;
            for (d, n) in layers {
                if keep.insert(d.clone()) {
                    total += n;
                }
            }
        }
        total
    }
}

/// When the image was made (its configuration says), else when it was
/// stored.
fn image_created_ns(rec: &velarx_db::ImageRecord) -> i64 {
    serde_json::from_str::<Value>(&rec.config)
        .ok()
        .and_then(|c| c["created"].as_str().map(convert::record_time_ns))
        .filter(|ns| *ns > 0)
        .unwrap_or_else(|| convert::record_time_ns(&rec.created_at))
}

/// What the images, the containers and the volumes use of the disk
/// (`DiskUsageInspect`); with `store`, the files of the store too: the
/// objects (and what a collection would free of them now) and the
/// composefs images.
pub(crate) async fn disk_usage(state: &AppState, store: bool) -> ApiResult<DiskUsageRecord> {
    let d = df_collect(state).await?;
    let size = |v: i64| v.max(0) as u64;
    // the walks of the volume mountpoints, in one turn of the blocking pool
    let mountpoints: Vec<std::path::PathBuf> =
        d.volumes.iter().map(|v| v.mountpoint.clone()).collect();
    let volume_sizes = tokio::task::spawn_blocking(move || {
        mountpoints
            .iter()
            .map(|p| dir_usage(p))
            .collect::<Vec<i64>>()
    })
    .await?;
    let images = d
        .images
        .iter()
        .map(|(rec, n, names)| ImageUsage {
            id: image_id(rec),
            names: names.clone(),
            digests: names
                .iter()
                .map(|n| super::images::repo_digest(n, &rec.manifest_digest.to_string()))
                .collect(),
            created_ns: image_created_ns(rec),
            size: size(*n),
            unique_size: size(d.unique_size(&rec.id)),
            containers: image_users(&d, rec) as u64,
        })
        .collect();
    let containers = d
        .containers
        .iter()
        .map(|c| {
            let image = d.images.iter().find(|(r, _, _)| r.id == c.image_id);
            Ok(ContainerUsage {
                id: c.id.clone(),
                name: container_name(c),
                image_id: image.map_or_else(|| c.image_id.clone(), |(r, _, _)| image_id(r)),
                command: command_of(c)?,
                volumes: mounted_volumes(c).len() as u64,
                rw_size: size(d.rw_size(&c.id)),
                size: size(image.map_or(0, |(_, s, _)| *s) + d.rw_size(&c.id)),
                created_ns: convert::record_time_ns(&c.created_at),
                state: d
                    .states
                    .get(&c.id)
                    .copied()
                    .unwrap_or_else(|| super::cinfo::run_state_of(c.state)),
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    let volumes = d
        .volumes
        .iter()
        .enumerate()
        .map(|(n, v)| VolumeUsage {
            name: v.name.clone(),
            mountpoint: v.mountpoint.to_string_lossy().to_string(),
            created_ns: convert::record_time_ns(&v.created_at),
            labels: v.labels.clone().into_iter().collect(),
            links: volume_links(&d, &v.name) as u64,
            size: size(volume_sizes[n]),
        })
        .collect();
    let (objects, composefs, pulling) = if store {
        let driver = state.image_service.storage().clone();
        let (objects, composefs) = tokio::task::spawn_blocking(move || {
            driver.usage().map(|usage| (usage.files, usage.artifacts))
        })
        .await?
        .map_err(|e| ApiError::internal(e.to_string()))?;
        // what a collection would free now, if nothing holds the store
        let freed = collector(state)
            .collect(velarx_core::services::GcOptions {
                dry_run: true,
                wait: false,
                ..Default::default()
            })
            .await
            .ok()
            .filter(|r| !r.skipped)
            .map(|r| r.bytes_freed);
        // the pulls in progress: the staging area of lazy pulls (a pull
        // that was cancelled goes with the next collection)
        let area = state.image_service.staging_area();
        let pulling = tokio::task::spawn_blocking(move || {
            let pulls = area.pulls();
            let cancelled = |p: &velarx_content::pull::staged::PullEntry| {
                p.state.state == velarx_content::pull::staged::PullState::Cancelled
            };
            let live = pulls.iter().filter(|p| !cancelled(p)).count() as u64;
            let size = velarx_core::storage_driver::objects::files_usage(area.root()).1;
            StoreUsage {
                count: live,
                size,
                // (what a cancelled pull fetched is in the pool, which the
                // pulls share: all of it is reclaimable only when no pull
                // is left that is not cancelled)
                reclaimable: Some(if live == 0 { size } else { 0 }),
            }
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
        (
            Some(StoreUsage {
                count: objects.0,
                size: objects.1,
                reclaimable: freed,
            }),
            Some(StoreUsage {
                count: composefs.0,
                size: composefs.1,
                reclaimable: None,
            }),
            Some(pulling),
        )
    } else {
        (None, None, None)
    };
    Ok(DiskUsageRecord {
        driver: state.image_service.storage().name().to_string(),
        images,
        containers,
        volumes,
        images_size: size(d.images_size()),
        images_reclaimable: size(d.reclaimable_images()),
        objects,
        composefs,
        pulling,
    })
}

/// What a system prune removed.
#[derive(Default)]
struct Pruned {
    pods: Vec<String>,
    containers: Vec<String>,
    networks: Vec<String>,
    /// Name and size.
    volumes: Vec<(String, i64)>,
    /// Id and size.
    images: Vec<(String, i64)>,
    /// The bytes of the volumes and of the writable layers of the containers
    /// removed, and what the removal of each image freed.
    reclaimed: i64,
}

/// The pods, containers, networks, volumes (with `with_volumes`) and images
/// (`all`: the unused ones too) that are not in use, removed; then the
/// garbage of the store is collected: what no image references any more and
/// the leftovers of pulls that died.
async fn prune_unused(
    state: &std::sync::Arc<AppState>,
    all: bool,
    with_volumes: bool,
    build: bool,
    filters: &Filters,
) -> ApiResult<Pruned> {
    // (before anything is removed)
    if let Some(k) = filters
        .keys()
        .find(|k| !matches!(*k, "label" | "label!" | "until"))
    {
        return Err(ApiError::bad_request(format!("invalid filter {k:?}")));
    }
    check_prune_until(filters)?;
    // the pods none of whose containers runs, as `pod prune` removes them:
    // by what their containers are, under the operation lock of the pod
    // (not by the state a start recorded, which a start or stop running
    // meanwhile has not settled yet)
    let mut out = Pruned {
        pods: super::pods::prune_of(state).await?,
        ..Default::default()
    };

    // (podman's --build: the containers of builds that are gone, whatever
    // their state)
    if build {
        out.containers = state
            .build_service
            .prune_containers()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    let (containers, written) = super::containers::prune_of(state, filters).await?;
    out.containers.extend(containers);
    out.reclaimed = out
        .reclaimed
        .saturating_add(i64::try_from(written).unwrap_or(i64::MAX));

    out.networks = super::networks::prune_of(state, filters).await?;

    // (the holder of a rootless bridge namespace whose last container went
    // without its cleanup)
    state
        .network_service
        .release_rootless_netns_if_unused()
        .await;

    if with_volumes {
        for (name, size) in super::volumes::prune_volumes(state, filters, false, true).await? {
            out.reclaimed = out.reclaimed.saturating_add(size);
            out.volumes.push((name, size));
        }
    }

    let image_filters = filter_args(filters);
    // (what each removal freed: its record and the layers it released)
    for (id, freed) in state.image_service.prune(all, &image_filters).await? {
        let freed = i64::try_from(freed).unwrap_or(i64::MAX);
        out.reclaimed = out.reclaimed.saturating_add(freed);
        out.images.push((id, freed));
    }
    Ok(out)
}

/// The garbage collector of the store of the daemon.
fn collector(state: &AppState) -> velarx_core::services::GcService {
    velarx_core::services::GcService::new(
        state.db.clone(),
        &state.config.paths(),
        state.image_service.storage().clone(),
    )
}

/// `SystemPrune`: what is not in use removed, then the garbage of the
/// store collected.
pub(crate) async fn prune_of(
    state: &Arc<AppState>,
    all: bool,
    with_volumes: bool,
    build: bool,
    filters: &Filters,
) -> ApiResult<SystemPruneReport> {
    let out = prune_unused(state, all, with_volumes, build, filters).await?;
    let collector = collector(state);
    let gc = collector
        .collect(velarx_core::services::GcOptions::default())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    state.image_service.forget_collected(&gc).await;
    // (the layers the collection released that the removal of an image had
    // to leave, a pull held them: each layer is released once, so it is
    // counted once, here or by the removal)
    let reclaimed = out
        .reclaimed
        .saturating_add(i64::try_from(gc.layers_size).unwrap_or(i64::MAX));
    let size = |v: i64| v.max(0) as u64;
    Ok(SystemPruneReport {
        pods: out.pods,
        containers: out.containers,
        networks: out.networks,
        volumes: out
            .volumes
            .into_iter()
            .map(|(name, n)| PrunedVolume {
                name,
                size: size(n),
            })
            .collect(),
        images: out
            .images
            .into_iter()
            .map(|(id, n)| velarx_proto::workload::PrunedImage {
                id: convert::strip_sha256(&id).to_string(),
                size: size(n),
            })
            .collect(),
        reclaimed: size(reclaimed),
    })
}

/// The refusal of `SystemReset` while a container runs, or while another
/// process uses the store; otherwise the store is this process's alone
/// until it ends (it starts again after the reset).
pub(crate) async fn refuse_reset_of(state: &Arc<AppState>) -> ApiResult<()> {
    if let Some(id) = super::containers::alive_of(state).await? {
        return Err(ApiError::conflict(format!(
            "container {id} is running: stop it before the reset"
        )));
    }
    velarx_core::services::claim_store(&state.config.paths())
        .map_err(|e| ApiError::conflict(e.to_string()))
}

/// `SystemReset`: everything the engine keeps removed, as a prune of all
/// with the volumes does, the secrets (their data is not in the store) and
/// the artifacts, then what the storage driver keeps and the engine's
/// state in the store.  The caller asked [`refuse_reset_of`] first.
pub(crate) async fn reset_of(state: &Arc<AppState>) -> ApiResult<()> {
    remove_all_of(state).await?;
    velarx_core::services::reset_store(&state.config.paths(), state.image_service.storage().clone())
        .await
        .map_err(|e| ApiError::internal(format!("cannot reset the store: {e}")))
}

/// What a reset removes through the engine: the containers, pods,
/// networks, volumes, images, secrets and artifacts.
async fn remove_all_of(state: &Arc<AppState>) -> ApiResult<()> {
    prune_of(state, true, true, true, &Filters::default()).await?;
    // (a container that cannot be removed, or one that started since the
    // refusal was asked, is only warned of by the prune)
    if let Some(left) = state.db.list_containers(true).await?.first() {
        return Err(ApiError::internal(format!(
            "container {} cannot be removed",
            left.id
        )));
    }
    super::secrets::remove_all_of(state).await?;
    for artifact in super::artifacts::list_of(state).await? {
        super::artifacts::remove_one(state, artifact.name).await?;
    }
    Ok(())
}

/// The checker of the store; `grace` is how long a leftover must be
/// unchanged to be taken for one (the configuration's by default).
fn checker(
    state: &AppState,
    grace: Option<std::time::Duration>,
) -> velarx_core::services::CheckService {
    velarx_core::services::CheckService::new(
        state.db.clone(),
        state.image_service.clone(),
        state.config.paths().staging(),
    )
    .with_grace(grace.unwrap_or(std::time::Duration::from_secs(
        state.config.storage.check_leftover_age_secs,
    )))
    .with_containers(state.container_service.clone())
    .with_volumes(state.volume_service.clone())
}

/// `SystemCheck`: the checker takes the lock of the store it needs.
pub(crate) async fn check_of(state: &AppState, spec: &CheckSpec) -> ApiResult<CheckReport> {
    let checker = checker(state, spec.max_age_ms.map(std::time::Duration::from_millis));
    let report = checker
        .check(spec)
        .await
        .map_err(|e| ApiError::internal(format!("Check failed: {e}")))?;
    if spec.repair {
        // (a holder of the rootless bridge namespace that nothing uses)
        state
            .network_service
            .release_rootless_netns_if_unused()
            .await;
    }
    Ok(report)
}

/// `SystemCollect`: collect what the store keeps for nothing.
pub(crate) async fn collect_of(
    state: &AppState,
    dry_run: bool,
    files: bool,
    layers: bool,
) -> ApiResult<GcReport> {
    use velarx_core::services::GcOptions;
    let options = GcOptions {
        dry_run,
        collect_files: files,
        collect_layers: layers,
        wait: true,
    };
    let report = collector(state)
        .collect(options)
        .await
        .map_err(|e| ApiError::internal(format!("Garbage collection failed: {e}")))?;
    state.image_service.forget_collected(&report).await;
    Ok(GcReport {
        files_removed: report.files_removed as u64,
        layers_removed: report.layers_removed as u64,
        staging_removed: report.staging_removed as u64,
        bytes_freed: report.bytes_freed,
        errors: report.errors,
        dry_run,
    })
}

/// Log in to the registry at `host`: the requests and the answers of the
/// registry are in a confined pull worker when the pulls are confined.  The
/// failure is what the registry (or the connection) said.
pub(crate) async fn login_of(
    state: &AppState,
    host: &str,
    access: &velarx_registry::auth::RegistryAccess,
) -> velarx_types::ImageResult<()> {
    state.image_service.login(host, access).await
}

#[cfg(test)]
mod df_tests {
    use super::*;

    #[test]
    fn the_distribution_is_read_from_an_os_release_text() {
        let text = "# a comment\nNAME=\"Fedora Linux\"\nID=fedora\nID_LIKE=\"rhel\"\nVERSION_ID=\"46\"\nVERSION_ID='47'\n";
        assert_eq!(os_release_value(text, "ID"), "fedora");
        // (the last assignment wins, as in the shell that sources the file)
        assert_eq!(os_release_value(text, "VERSION_ID"), "47");
        assert_eq!(os_release_value(text, "VARIANT_ID"), "");
        assert_eq!(os_release_value("", "ID"), "");
    }

    #[test]
    fn the_size_of_a_directory_counts_its_files_and_entries_not_beyond_a_depth() {
        let d = tempfile::tempdir().unwrap();
        let mut deep = d.path().to_path_buf();
        std::fs::write(deep.join("f"), "12345").unwrap();
        std::os::unix::fs::symlink("/", deep.join("l")).unwrap();
        for i in 1..=34 {
            deep.push("d");
            std::fs::create_dir(&deep).unwrap();
            // (the directories below the 32nd are not listed)
            let size = if i >= 33 { 1 << 20 } else { 1 };
            std::fs::write(deep.join("f"), vec![0u8; size]).unwrap();
        }
        let used = dir_usage(d.path());
        assert!((5 + 32..1 << 20).contains(&used), "{used}");
        assert_eq!(dir_usage(&d.path().join("nothing")), 0);
    }

    /// A store whose layers lack a column fails the disk usage: no image
    /// shown with the size of its manifest and configuration alone.
    #[tokio::test]
    async fn a_store_of_another_shape_fails_the_disk_usage() {
        use crate::api::podman::test_store;
        let dir = tempfile::tempdir().unwrap();
        let state = test_store::state_in(dir.path()).await;
        test_store::image(&state, "img-a").await;
        assert_eq!(df_collect(&state).await.unwrap().images.len(), 1);
        test_store::alter(
            &state,
            "ALTER TABLE layers RENAME COLUMN diff_id_other TO gone",
        );
        let Err(e) = df_collect(&state).await else {
            panic!("the disk usage of a store of another shape must fail");
        };
        assert!(
            e.message
                .starts_with("computing the disk usage: reading an image (its layers)"),
            "{}",
            e.message
        );
    }

    /// A container whose configuration cannot be read is not left out of the
    /// disk usage, nor shown without its command.
    #[tokio::test]
    async fn a_container_that_cannot_be_read_fails_the_disk_usage_naming_it() {
        use crate::api::podman::test_store;
        let dir = tempfile::tempdir().unwrap();
        let state = test_store::state_in(dir.path()).await;
        test_store::image(&state, "img-a").await;
        test_store::container(&state, "c9", "img-a", "not json").await;
        let Err(e) = disk_usage(&state, false).await else {
            panic!("a container that cannot be read must fail the disk usage");
        };
        assert!(e.message.starts_with("container c9: "), "{}", e.message);
    }

    #[test]
    fn shared_layers_count_once() {
        let l = |d: &str, n: i64| (d.to_string(), n);
        let layers = HashMap::from([
            ("base".to_string(), (10, vec![l("a", 1000)])),
            ("child".to_string(), (20, vec![l("a", 1000), l("b", 300)])),
            // (a layer twice in an image is not shared with another image)
            ("twice".to_string(), (1, vec![l("c", 5), l("c", 5)])),
        ]);
        let d = Df {
            containers: Vec::new(),
            images: Vec::new(),
            volumes: Vec::new(),
            layer_users: count_layer_users(&layers),
            layers,
            rw: HashMap::from([("c1".to_string(), 7)]),
            read_only: Default::default(),
            elsewhere: Default::default(),
            states: HashMap::new(),
        };
        // the base has nothing of its own but its metadata
        assert_eq!(d.unique_size("base"), 10);
        assert_eq!(d.unique_size("child"), 320);
        assert_eq!(d.unique_size("nosuch"), 0);
        assert_eq!(d.unique_size("twice"), 11);
        assert_eq!(d.images_size(), 10 + 20 + 1000 + 300 + 1 + 5);
        assert_eq!((d.rw_size("c1"), d.rw_size("c2")), (7, 0));
    }

    #[test]
    fn what_an_additional_store_has_is_not_reclaimable() {
        let l = |d: &str, n: i64| (d.to_string(), n);
        let image = |id: &str| velarx_db::ImageRecord {
            id: id.to_string(),
            manifest_digest: velarx_types::digest::Digest::empty(
                velarx_types::digest::Algorithm::Sha256,
            ),
            config_digest: velarx_types::digest::Digest::empty(
                velarx_types::digest::Algorithm::Sha256,
            ),
            manifest: String::new(),
            config: String::new(),
            created_at: String::new(),
            ..Default::default()
        };
        let layers = HashMap::from([
            ("ro".to_string(), (10, vec![l("a", 1000)])),
            ("own".to_string(), (20, vec![l("a", 1000), l("b", 300)])),
        ]);
        let mut d = Df {
            containers: Vec::new(),
            images: vec![
                (image("ro"), 1010, Vec::new()),
                (image("own"), 1320, Vec::new()),
            ],
            volumes: Vec::new(),
            layer_users: count_layer_users(&layers),
            layers,
            rw: HashMap::new(),
            read_only: Default::default(),
            elsewhere: Default::default(),
            states: HashMap::new(),
        };
        assert_eq!(d.reclaimable_images(), 10 + 20 + 1000 + 300);
        // (the layer the read-only image has stays too)
        d.read_only.insert("ro".to_string());
        assert_eq!(d.reclaimable_images(), 20 + 300);
        // (an image of this store whose layer an additional store has)
        d.read_only.clear();
        d.elsewhere.insert("b".to_string());
        assert_eq!(d.reclaimable_images(), 10 + 20 + 1000);
    }
}
