//! OCI image processing and filesystem construction.
//!
//! This module handles the conversion of OCI container image layers into composefs filesystems.
//! It processes tar entries from container layers, handles overlayfs semantics like whiteouts,
//! and constructs the final filesystem tree that can be mounted or analyzed.
//!
//! The main functionality centers around `create_filesystem()` which takes an OCI image configuration
//! and builds a complete filesystem by processing all layers in order. The `process_layer()` function
//! applies whiteouts before ordinary entries so that they affect only lower layers.

use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};

use anyhow::{Context, Result, ensure};
use composefs::digest::{Digest, Sha256};
use composefs::util::DigestWrite;
use fn_error_context::context;

use composefs::{
    fsverity::FsVerityHashValue,
    generic_tree::{ImageError, OciTransformOptions},
    repository::Repository,
    tree::{Directory, FileSystem, Inode, Stat},
};

use containers_image_proxy::oci_spec::image::Digest as OciDigest;

use crate::skopeo::TAR_LAYER_CONTENT_TYPE;
use crate::tar::{TarEntry, TarItem};

fn whiteout_name(path: &Path) -> Option<&OsStr> {
    path.file_name()?
        .as_bytes()
        .strip_prefix(b".wh.")
        .map(OsStr::from_bytes)
}

/// Apply a layer's whiteouts to the lower tree before adding its ordinary
/// entries. Replay the splitstream rather than buffering the layer, retaining
/// tar order for directory metadata, replacements, and hardlink targets.
///
/// This costs two sequential decompression/parsing passes over the splitstream's
/// inline data (including headers and small files), but does not read external
/// file payloads or retain the layer's entries in memory. Content checksum
/// validation, when needed, is performed separately by [`create_filesystem`].
#[context("Processing container layer")]
pub fn process_layer<ObjectID: FsVerityHashValue>(
    filesystem: &mut FileSystem<ObjectID>,
    repo: &Repository<ObjectID>,
    layer_verity: &ObjectID,
) -> Result<()> {
    for whiteouts in [true, false] {
        let mut stream = repo.open_stream("", Some(layer_verity), Some(TAR_LAYER_CONTENT_TYPE))?;
        while let Some(entry) = crate::tar::get_entry(&mut stream)? {
            if whiteout_name(&entry.path).is_some() == whiteouts {
                process_entry(filesystem, entry)?;
            }
        }
    }
    Ok(())
}

/// Processes a single tar entry and adds it to the filesystem.
///
/// Handles various tar entry types (regular files, directories, symlinks, hardlinks, devices, fifos)
/// and implements overlayfs whiteout semantics for proper layer merging. Files named `.wh.<name>`
/// delete the corresponding file, and `.wh..wh..opq` marks a directory as opaque (clearing all contents).
/// Whiteouts under missing or non-directory parents are no-ops.
///
/// This function has no layer boundary information: callers assembling layers
/// must apply all whiteouts before ordinary entries, as in [`process_layer`],
/// so they affect only lower-layer contents. Do not call it in raw tar order.
///
/// Returns an error if the entry cannot be processed or added to the filesystem.
#[context("Processing tar entry")]
pub fn process_entry<ObjectID: FsVerityHashValue>(
    filesystem: &mut FileSystem<ObjectID>,
    entry: TarEntry<ObjectID>,
) -> Result<()> {
    if let Some(whiteout) = whiteout_name(&entry.path) {
        let (dir, _) = match filesystem.root.split_mut(entry.path.as_os_str()) {
            Ok(pair) => pair,
            // Absent and non-directory lower parents have no children to hide.
            // A non-directory may be replaced by a directory in this layer.
            // This also handles nested markers after an ancestor was removed.
            Err(ImageError::NotFound(_) | ImageError::NotADirectory(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if whiteout.as_bytes() == b".wh..opq" {
            dir.clear();
        } else {
            dir.remove(whiteout);
        }
        return Ok(());
    }

    if entry.path.file_name().is_none() {
        // special handling for the root directory
        ensure!(
            matches!(entry.item, TarItem::Directory),
            "Unpacking layer tar: filename {:?} must be a directory",
            entry.path
        );

        // Update the stat, but don't do anything else
        filesystem.set_root_stat(entry.stat);
        return Ok(());
    }

    let inode = match entry.item {
        TarItem::Directory => Inode::Directory(Box::from(Directory::new(entry.stat))),
        TarItem::Leaf(content) => {
            let id = filesystem.push_leaf(entry.stat, content);
            Inode::leaf(id)
        }
        TarItem::Hardlink(target) => {
            let context = || {
                format!(
                    "Resolving hardlink target {target:?} for container layer entry {:?}",
                    entry.path
                )
            };
            let (dir, filename) = filesystem.root.split(&target).with_context(context)?;
            Inode::leaf(dir.leaf_id(filename).with_context(context)?)
        }
    };

    let (dir, filename) = filesystem
        .root
        .split_mut(entry.path.as_os_str())
        .with_context(|| {
            format!(
                "Resolving destination parent for container layer entry {:?}",
                entry.path
            )
        })?;

    dir.merge(filename, inode);

    Ok(())
}

/// Creates a filesystem from the given OCI container.  No special transformations are performed to
/// make the filesystem bootable.
///
/// OCI container layer tars often don't include a root directory entry, and when they do,
/// container runtimes typically ignore it (using hardcoded defaults instead). This makes
/// root metadata non-deterministic. To ensure consistent digests, this function copies
/// root metadata from `/usr` after processing all layers.
/// See: <https://github.com/containers/storage/pull/743>
///
/// If `config_verity` is given it is used to get the OCI config splitstream by its fs-verity ID
/// and the entire process is substantially faster.  If it is not given, the config and layers will
/// be hashed to ensure that they match their claimed blob IDs.
///
/// Configurable OCI transform options (currently just the xattr filtering
/// mode; see [`OciTransformOptions`]) are applied via `options`.
pub fn create_filesystem<ObjectID: FsVerityHashValue>(
    repo: &Repository<ObjectID>,
    config_name: &OciDigest,
    config_verity: Option<&ObjectID>,
    options: &OciTransformOptions,
) -> Result<FileSystem<ObjectID>> {
    let mut filesystem = FileSystem::new(Stat::uninitialized());

    let oc = crate::open_config(repo, config_name, config_verity)?;
    let config = oc.config;
    let map = oc.layer_refs;

    for diff_id in config.rootfs().diff_ids() {
        let layer_verity = map
            .get(diff_id.as_str())
            .context("OCI config splitstream missing named ref to layer {diff_id}")?;

        if config_verity.is_none() {
            // We don't have any proof that the named references in the config splitstream are
            // trustworthy. We have no choice but to perform expensive validation of the layer
            // stream.
            let mut layer_stream =
                repo.open_stream("", Some(layer_verity), Some(TAR_LAYER_CONTENT_TYPE))?;
            let mut context = DigestWrite(Sha256::new());
            layer_stream.cat(repo, &mut context)?;
            let content_hash = crate::sha256_output_to_digest(context.finalize());
            ensure!(
                content_hash.as_ref() == diff_id,
                "Layer has incorrect checksum"
            );
        }

        process_layer(&mut filesystem, repo, layer_verity)?;
    }

    // Apply OCI container transformations for consistent digests.  This also
    // compacts the leaves table, dropping any orphaned by whiteout processing
    // and layer merging above.
    // See https://github.com/containers/composefs-rs/issues/132
    filesystem.transform_for_oci(options)?;

    debug_assert!(
        filesystem.fsck().is_ok(),
        "create_filesystem produced invalid filesystem"
    );
    Ok(filesystem)
}

#[cfg(test)]
mod test {
    use composefs::{
        dumpfile::write_dumpfile,
        fsverity::Sha256HashValue,
        repository::RepositoryConfig,
        tree::{LeafContent, RegularFile, Stat},
    };
    use std::{collections::BTreeMap, io::BufRead, path::PathBuf};

    use super::*;

    fn file_entry<ObjectID: FsVerityHashValue>(path: &str) -> TarEntry<ObjectID> {
        TarEntry {
            path: PathBuf::from(path),
            stat: Stat {
                st_mode: 0o644,
                st_uid: 0,
                st_gid: 0,
                st_mtim_sec: 0,
                st_mtim_nsec: 0,
                xattrs: BTreeMap::new(),
            },
            item: TarItem::Leaf(LeafContent::Regular(RegularFile::Inline([].into()))),
        }
    }

    fn dir_entry<ObjectID: FsVerityHashValue>(path: &str) -> TarEntry<ObjectID> {
        TarEntry {
            path: PathBuf::from(path),
            stat: Stat {
                st_mode: 0o755,
                st_uid: 0,
                st_gid: 0,
                st_mtim_sec: 0,
                st_mtim_nsec: 0,
                xattrs: BTreeMap::new(),
            },
            item: TarItem::Directory,
        }
    }

    fn assert_files(fs: &FileSystem<impl FsVerityHashValue>, expected: &[&str]) -> Result<()> {
        let mut out = vec![];
        write_dumpfile(&mut out, fs)?;
        let actual: Vec<String> = out
            .lines()
            .map(|line| line.unwrap().split_once(' ').unwrap().0.into())
            .collect();

        similar_asserts::assert_eq!(actual, expected);
        Ok(())
    }

    fn append_tar_dir(builder: &mut ::tar::Builder<Vec<u8>>, name: &str) {
        let mut header = ::tar::Header::new_ustar();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(0o755);
        header.set_entry_type(::tar::EntryType::Directory);
        header.set_size(0);
        builder
            .append_data(&mut header, name, std::io::empty())
            .unwrap();
    }

    /// Append a regular file with explicit content bytes to a tar builder.
    fn append_tar_file(builder: &mut ::tar::Builder<Vec<u8>>, name: &str, content: &[u8]) {
        let mut header = ::tar::Header::new_ustar();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(0o644);
        header.set_entry_type(::tar::EntryType::Regular);
        header.set_size(content.len() as u64);
        builder.append_data(&mut header, name, content).unwrap();
    }

    /// Append a symlink entry to a tar builder.
    fn append_tar_symlink(builder: &mut ::tar::Builder<Vec<u8>>, name: &str, target: &str) {
        let mut header = ::tar::Header::new_ustar();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(0o777);
        header.set_entry_type(::tar::EntryType::Symlink);
        header.set_size(0);
        builder.append_link(&mut header, name, target).unwrap();
    }

    /// Append a hardlink entry to a tar builder.
    fn append_tar_hardlink(builder: &mut ::tar::Builder<Vec<u8>>, name: &str, target: &str) {
        let mut header = ::tar::Header::new_ustar();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(0o644);
        header.set_entry_type(::tar::EntryType::Link);
        header.set_size(0);
        builder.append_link(&mut header, name, target).unwrap();
    }

    /// Build a realistic busybox-like container filesystem as a tar archive.
    ///
    /// Exercises directories, regular files (both inline and external), symlinks,
    /// and hardlinks. Returns `(tar_bytes, "sha256:<hex>")`.
    fn build_baseimage() -> (Vec<u8>, String) {
        let mut builder = ::tar::Builder::new(vec![]);

        // Directories (sorted at each level for deterministic output)
        append_tar_dir(&mut builder, "bin"); // will be replaced by symlink below
        append_tar_dir(&mut builder, "etc");
        append_tar_dir(&mut builder, "tmp");
        append_tar_dir(&mut builder, "usr");
        append_tar_dir(&mut builder, "usr/bin");
        append_tar_dir(&mut builder, "usr/lib");
        append_tar_dir(&mut builder, "usr/share");
        append_tar_dir(&mut builder, "usr/share/doc");
        append_tar_dir(&mut builder, "var");
        append_tar_dir(&mut builder, "var/log");

        // Regular files — inline (<=64 bytes, the INLINE_CONTENT_MAX_V0 threshold)
        append_tar_file(&mut builder, "etc/hostname", b"busybox-container\n");
        append_tar_file(
            &mut builder,
            "etc/resolv.conf",
            b"nameserver 8.8.8.8\nnameserver 8.8.4.4\n",
        );

        // Regular files — external (>64 bytes)
        append_tar_file(
            &mut builder,
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:Nobody:/nonexistent:/usr/sbin/nologin\n\
              daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
        );

        // Large external files with recognizable byte patterns
        let busybox_content: Vec<u8> = (0..65536u64).map(|i| (i % 251) as u8).collect();
        append_tar_file(&mut builder, "usr/bin/busybox", &busybox_content);

        let libc_content: Vec<u8> = (0..32768u64).map(|i| (i % 241) as u8).collect();
        append_tar_file(&mut builder, "usr/lib/libc.so", &libc_content);

        let readme_content = "composefs-rs test image\n\
            This is a synthetic busybox-like filesystem used for round-trip testing.\n\
            It exercises inline files, external files, symlinks, and hardlinks.\n\
            The filesystem layout mimics a minimal container image with /usr merge.\n\
            Generated by build_baseimage() in the composefs-oci test suite.\n\
            ----\n\
            Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod\n\
            tempor incididunt ut labore et dolore magna aliqua.\n";
        append_tar_file(
            &mut builder,
            "usr/share/doc/README",
            readme_content.as_bytes(),
        );

        let messages_content: Vec<u8> = (0..8192u64).map(|i| (i % 239) as u8).collect();
        append_tar_file(&mut builder, "var/log/messages", &messages_content);

        // Symlinks (sorted within each directory)
        append_tar_symlink(&mut builder, "usr/bin/cat", "busybox");
        append_tar_symlink(&mut builder, "usr/bin/ls", "busybox");
        append_tar_symlink(&mut builder, "usr/bin/sh", "busybox");
        append_tar_symlink(&mut builder, "usr/lib/libc.so.6", "libc.so");

        // Hardlink: /usr/bin/cp -> /usr/bin/busybox (must appear after busybox)
        append_tar_hardlink(&mut builder, "usr/bin/cp", "usr/bin/busybox");

        // Directory symlink: /bin -> usr/bin (after /usr/bin directory exists)
        // We already created /bin as a directory above; overwrite it with a symlink.
        // In tar, later entries replace earlier ones, so this replaces the dir.
        append_tar_symlink(&mut builder, "bin", "usr/bin");

        let data = builder.into_inner().unwrap();
        let diff_id = crate::sha256_content_digest(&data).to_string();
        (data, diff_id)
    }

    /// Import real tar layers and assemble them through the production OCI path.
    async fn filesystem_from_tars(layers: &[Vec<u8>]) -> Result<FileSystem<Sha256HashValue>> {
        let test_repo = composefs::test::TestRepo::<Sha256HashValue>::new();
        let repo = &test_repo.repo;
        let mut config_stream = repo.create_stream(crate::skopeo::OCI_CONFIG_CONTENT_TYPE)?;
        let mut diff_ids = vec![];
        for tar in layers {
            let digest = crate::sha256_content_digest(tar);
            let (verity, _) = crate::import_layer(repo, &digest, None, &tar[..]).await?;
            config_stream.add_named_stream_ref(digest.as_ref(), &verity);
            diff_ids.push(digest.to_string());
        }
        let config = crate::test_util::make_config_json(&diff_ids);
        let digest = crate::sha256_content_digest(&config);
        config_stream.write_external(&config)?;
        repo.write_stream(config_stream, &crate::config_identifier(&digest), None)?;
        create_filesystem(repo, &digest, None, &OciTransformOptions::default())
    }

    #[tokio::test]
    async fn test_layer_whiteout_file_order() -> Result<()> {
        for lower_exists in [false, true] {
            for marker_position in 0..=2 {
                let mut lower = ::tar::Builder::new(vec![]);
                append_tar_dir(&mut lower, "usr");
                if lower_exists {
                    append_tar_file(&mut lower, "usr/file", b"lower");
                }
                let mut upper = ::tar::Builder::new(vec![]);
                for position in 0..=2 {
                    if position == marker_position {
                        append_tar_file(&mut upper, "usr/.wh.file", b"");
                    }
                    match position {
                        0 => append_tar_file(&mut upper, "usr/file", b"upper"),
                        1 => append_tar_hardlink(&mut upper, "usr/link", "usr/file"),
                        _ => {}
                    }
                }
                let layers = vec![lower.into_inner()?, upper.into_inner()?];
                let fs = filesystem_from_tars(&layers).await?;
                assert_files(&fs, &["/", "/usr", "/usr/file", "/usr/link"]).with_context(|| {
                    format!("lower={lower_exists}, marker_position={marker_position}")
                })?;
                let (dir, name) = fs.root.split(OsStr::new("/usr/file"))?;
                let id = dir.leaf_id(name)?;
                assert_eq!(id, dir.leaf_id(OsStr::new("link"))?);
                assert!(matches!(
                    &fs.leaf(id).content,
                    LeafContent::Regular(RegularFile::Inline(data)) if data.as_ref() == b"upper"
                ));

                // A subsequent layer must still be able to remove the survivor.
                let mut removal = ::tar::Builder::new(vec![]);
                append_tar_file(&mut removal, "usr/.wh.file", b"");
                let mut layers = layers;
                layers.push(removal.into_inner()?);
                let fs = filesystem_from_tars(&layers).await?;
                assert_files(&fs, &["/", "/usr", "/usr/link"])?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_layer_whiteout_opaque_order() -> Result<()> {
        for marker_position in 0..=3 {
            let mut lower = ::tar::Builder::new(vec![]);
            append_tar_dir(&mut lower, "usr");
            append_tar_dir(&mut lower, "usr/sub");
            append_tar_file(&mut lower, "usr/sub/old", b"lower subtree");
            append_tar_file(&mut lower, "usr/old", b"lower child");
            let mut upper = ::tar::Builder::new(vec![]);
            for position in 0..=3 {
                if position == marker_position {
                    append_tar_file(&mut upper, "usr/.wh..wh..opq", b"");
                }
                match position {
                    0 => append_tar_file(&mut upper, "usr/new", b"upper child"),
                    1 => append_tar_dir(&mut upper, "usr/sub"),
                    2 => append_tar_file(&mut upper, "usr/sub/new", b"upper subtree"),
                    _ => {}
                }
            }
            let fs = filesystem_from_tars(&[lower.into_inner()?, upper.into_inner()?]).await?;
            assert_files(&fs, &["/", "/usr", "/usr/new", "/usr/sub", "/usr/sub/new"])
                .with_context(|| format!("opaque position={marker_position}"))?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_layer_whiteout_missing_and_overlapping_parents() -> Result<()> {
        for markers in [
            &["usr/new/.wh.missing", "usr/new/.wh..wh..opq"][..],
            &["usr/.wh.new", "usr/new/.wh.missing", "usr/new/.wh..wh..opq"],
            &["usr/new/.wh..wh..opq", "usr/new/.wh.missing", "usr/.wh.new"],
            &["usr/.wh..wh..opq", "usr/new/.wh..wh..opq"],
            &["usr/new/.wh..wh..opq", "usr/.wh..wh..opq"],
        ] {
            for lower_exists in [false, true] {
                let mut lower = ::tar::Builder::new(vec![]);
                append_tar_dir(&mut lower, "usr");
                if lower_exists {
                    append_tar_dir(&mut lower, "usr/new");
                    append_tar_file(&mut lower, "usr/new/missing", b"lower");
                }
                let mut upper = ::tar::Builder::new(vec![]);
                for marker in markers {
                    append_tar_file(&mut upper, marker, b"");
                }
                append_tar_dir(&mut upper, "usr/new");
                append_tar_file(&mut upper, "usr/new/keep", b"upper");
                let fs = filesystem_from_tars(&[lower.into_inner()?, upper.into_inner()?]).await?;
                assert_files(&fs, &["/", "/usr", "/usr/new", "/usr/new/keep"])?;
            }
        }

        // Non-directory lower parents have no children to hide either.
        for symlink in [false, true] {
            for marker in ["usr/new/.wh.file", "usr/new/.wh..wh..opq"] {
                let mut lower = ::tar::Builder::new(vec![]);
                append_tar_dir(&mut lower, "usr");
                if symlink {
                    append_tar_symlink(&mut lower, "usr/new", "elsewhere");
                } else {
                    append_tar_file(&mut lower, "usr/new", b"lower");
                }
                let mut upper = ::tar::Builder::new(vec![]);
                append_tar_dir(&mut upper, "usr/new");
                append_tar_file(&mut upper, marker, b"");
                append_tar_file(&mut upper, "usr/new/keep", b"upper");
                let fs = filesystem_from_tars(&[lower.into_inner()?, upper.into_inner()?]).await?;
                assert_files(&fs, &["/", "/usr", "/usr/new", "/usr/new/keep"])?;
            }
        }

        // Ordinary entries still require directory parents.
        for parent_is_file in [true, false] {
            let mut lower = ::tar::Builder::new(vec![]);
            append_tar_dir(&mut lower, "usr");
            if parent_is_file {
                append_tar_file(&mut lower, "usr/new", b"not a directory");
            }
            let mut upper = ::tar::Builder::new(vec![]);
            append_tar_file(&mut upper, "usr/new/file", b"");
            let error = filesystem_from_tars(&[lower.into_inner()?, upper.into_inner()?])
                .await
                .unwrap_err();
            assert!(matches!(
                (
                    error.downcast_ref::<composefs::generic_tree::ImageError>(),
                    parent_is_file
                ),
                (
                    Some(composefs::generic_tree::ImageError::NotADirectory(_)),
                    true
                ) | (
                    Some(composefs::generic_tree::ImageError::NotFound(_)),
                    false
                )
            ));
        }
        Ok(())
    }

    /// Comprehensive round-trip test: build a busybox-like tar layer via
    /// `build_baseimage()`, import it with `import_layer()`, read it back
    /// with `get_entry()`, and verify every entry type round-trips correctly.
    #[tokio::test]
    async fn test_build_baseimage_roundtrip() -> Result<()> {
        use composefs::{
            INLINE_CONTENT_MAX_V0,
            repository::{Repository, RepositoryConfig},
            test::tempdir,
        };
        use rustix::fs::CWD;
        use std::ffi::OsStr;
        use std::sync::Arc;

        let (tar_data, diff_id_str) = build_baseimage();
        let diff_id: OciDigest = diff_id_str.parse()?;

        let repo_dir = tempdir();
        let repo_path = repo_dir.path().join("repo");
        let (repo, _) = Repository::<Sha256HashValue>::init_path(
            CWD,
            &repo_path,
            RepositoryConfig::default().set_insecure(),
        )?;
        let repo = Arc::new(repo);
        let (verity, _stats) =
            crate::import_layer(&repo, &diff_id, Some("layer"), &tar_data[..]).await?;

        let mut stream = repo.open_stream("refs/layer", Some(&verity), None)?;
        let mut entries = vec![];
        while let Some(entry) = crate::tar::get_entry(&mut stream)? {
            entries.push(entry);
        }

        // Build a lookup by path for easier assertions
        let by_path = |p: &str| -> &TarEntry<Sha256HashValue> {
            entries
                .iter()
                .find(|e| e.path == PathBuf::from(p))
                .unwrap_or_else(|| panic!("missing entry for {p}"))
        };

        // --- Directories ---
        let expected_dirs = [
            "/bin", // initial dir entry (later overwritten by symlink in tar, but splitstream preserves order)
            "/etc",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/lib",
            "/usr/share",
            "/usr/share/doc",
            "/var",
            "/var/log",
        ];
        for dir in &expected_dirs {
            let entry = by_path(dir);
            assert!(
                matches!(entry.item, TarItem::Directory),
                "{dir} should be a directory, got {:?}",
                entry.item
            );
            assert_eq!(entry.stat.st_mode, 0o755, "{dir} mode");
        }

        // --- Inline files (<=INLINE_CONTENT_MAX_V0 bytes) ---
        let hostname = by_path("/etc/hostname");
        match &hostname.item {
            TarItem::Leaf(LeafContent::Regular(RegularFile::Inline(data))) => {
                assert_eq!(data.as_ref(), b"busybox-container\n");
                assert!(
                    data.len() <= INLINE_CONTENT_MAX_V0,
                    "hostname should be inline ({} bytes <= {INLINE_CONTENT_MAX_V0})",
                    data.len()
                );
            }
            other => panic!("expected inline file for /etc/hostname, got {other:?}"),
        }

        let resolv = by_path("/etc/resolv.conf");
        match &resolv.item {
            TarItem::Leaf(LeafContent::Regular(RegularFile::Inline(data))) => {
                assert!(data.starts_with(b"nameserver"));
                assert!(
                    data.len() <= INLINE_CONTENT_MAX_V0,
                    "resolv.conf should be inline ({} bytes <= {INLINE_CONTENT_MAX_V0})",
                    data.len()
                );
            }
            other => panic!("expected inline file for /etc/resolv.conf, got {other:?}"),
        }

        // --- External files (>INLINE_CONTENT_MAX_V0 bytes) ---
        let passwd = by_path("/etc/passwd");
        match &passwd.item {
            TarItem::Leaf(LeafContent::Regular(RegularFile::External(_, size))) => {
                assert!(
                    *size as usize > INLINE_CONTENT_MAX_V0,
                    "passwd should be external ({size} bytes > {INLINE_CONTENT_MAX_V0})"
                );
            }
            other => panic!("expected external file for /etc/passwd, got {other:?}"),
        }

        let busybox = by_path("/usr/bin/busybox");
        match &busybox.item {
            TarItem::Leaf(LeafContent::Regular(RegularFile::External(_, size))) => {
                assert_eq!(*size, 65536, "busybox should be 64KB");
            }
            other => panic!("expected external file for /usr/bin/busybox, got {other:?}"),
        }

        let libc = by_path("/usr/lib/libc.so");
        match &libc.item {
            TarItem::Leaf(LeafContent::Regular(RegularFile::External(_, size))) => {
                assert_eq!(*size, 32768, "libc.so should be 32KB");
            }
            other => panic!("expected external file for /usr/lib/libc.so, got {other:?}"),
        }

        let readme = by_path("/usr/share/doc/README");
        match &readme.item {
            TarItem::Leaf(LeafContent::Regular(RegularFile::External(_, size))) => {
                assert!(
                    *size as usize > INLINE_CONTENT_MAX_V0,
                    "README should be external ({size} bytes)"
                );
            }
            other => panic!("expected external file for README, got {other:?}"),
        }

        let messages = by_path("/var/log/messages");
        match &messages.item {
            TarItem::Leaf(LeafContent::Regular(RegularFile::External(_, size))) => {
                assert_eq!(*size, 8192, "messages should be 8KB");
            }
            other => panic!("expected external file for /var/log/messages, got {other:?}"),
        }

        // --- Symlinks ---
        let symlinks = [
            ("/usr/bin/cat", "busybox"),
            ("/usr/bin/ls", "busybox"),
            ("/usr/bin/sh", "busybox"),
            ("/usr/lib/libc.so.6", "libc.so"),
        ];
        for (path, target) in &symlinks {
            let entry = by_path(path);
            match &entry.item {
                TarItem::Leaf(LeafContent::Symlink(t)) => {
                    assert_eq!(&**t, OsStr::new(target), "{path} symlink target");
                }
                other => panic!("expected symlink for {path}, got {other:?}"),
            }
        }

        // --- Hardlink ---
        // The hardlink /usr/bin/cp -> /usr/bin/busybox appears as a Hardlink variant
        let cp = by_path("/usr/bin/cp");
        match &cp.item {
            TarItem::Hardlink(target) => {
                assert_eq!(target, OsStr::new("/usr/bin/busybox"), "cp hardlink target");
            }
            other => panic!("expected hardlink for /usr/bin/cp, got {other:?}"),
        }

        // The /bin symlink replaces the earlier /bin directory in the tar stream.
        // Both entries appear in the splitstream since it preserves raw tar order.
        // Find the *last* /bin entry, which should be the symlink.
        let bin_entries: Vec<_> = entries
            .iter()
            .filter(|e| e.path == PathBuf::from("/bin"))
            .collect();
        assert!(
            bin_entries.len() >= 2,
            "/bin should appear as both a directory and a symlink"
        );
        let last_bin = bin_entries.last().unwrap();
        match &last_bin.item {
            TarItem::Leaf(LeafContent::Symlink(t)) => {
                assert_eq!(&**t, OsStr::new("usr/bin"), "/bin symlink target");
            }
            other => panic!("expected symlink for final /bin, got {other:?}"),
        }

        // --- Total entry count ---
        // 10 dirs + 7 files + 4 symlinks + 1 hardlink + 1 /bin symlink = 23
        // Plus the original /bin dir entry = 24 total
        let expected_count = 10  // directories (including initial /bin)
            + 7   // regular files
            + 4   // symlinks (cat, ls, sh, libc.so.6)
            + 1   // hardlink (cp)
            + 1; // /bin symlink (replaces the dir)
        assert_eq!(
            entries.len(),
            expected_count,
            "total entry count (dirs + files + symlinks + hardlinks)"
        );

        Ok(())
    }

    #[test]
    fn test_process_entry_errors_report_full_path() -> Result<()> {
        use composefs::generic_tree::ImageError;

        for (destination, target, expected_error) in [
            ("/usr/missing/file", None, "not found"),
            ("/usr/file/child", None, "not a directory"),
            ("/usr/link", Some("/usr/missing/target"), "not found"),
            ("/usr/link", Some("/usr/absent"), "not found"),
            ("/usr/link", Some("/usr/file/target"), "not a directory"),
            ("/usr/link", Some("/usr/directory"), "is a directory"),
        ] {
            let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());
            process_entry(&mut fs, dir_entry("/usr"))?;
            process_entry(&mut fs, dir_entry("/usr/directory"))?;
            process_entry(&mut fs, file_entry("/usr/file"))?;
            let mut entry = file_entry(destination);
            if let Some(target) = target {
                entry.item = TarItem::Hardlink(OsStr::new(target).into());
            }

            let err = process_entry(&mut fs, entry).unwrap_err();
            let chain = format!("{err:#}");
            assert!(chain.contains("Processing tar entry"), "{chain}");
            assert!(chain.contains(destination), "{chain}");
            if let Some(target) = target {
                assert!(chain.contains("Resolving hardlink target"), "{chain}");
                assert!(chain.contains(target), "{chain}");
            } else {
                assert!(chain.contains("Resolving destination parent"), "{chain}");
            }
            match (err.downcast_ref::<ImageError>(), expected_error) {
                (Some(ImageError::NotFound(_)), "not found")
                | (Some(ImageError::NotADirectory(_)), "not a directory")
                | (Some(ImageError::IsADirectory(_)), "is a directory") => {}
                _ => panic!("Unexpected error category: {chain}"),
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_layer_whiteout_preserves_order_and_metadata() -> Result<()> {
        let mut expected = None;
        for marker_position in 0..=4 {
            let mut tar = ::tar::Builder::new(vec![]);
            for position in 0..=4 {
                if position == marker_position {
                    append_tar_file(&mut tar, ".wh..wh..opq", b"");
                }
                match position {
                    0 => append_tar_dir(&mut tar, "."),
                    1 => append_tar_dir(&mut tar, "usr"),
                    2 => append_tar_file(&mut tar, "usr/file", b"original"),
                    3 => append_tar_hardlink(&mut tar, "usr/link", "usr/file"),
                    _ => {}
                }
            }
            // A later replacement must not change an earlier hardlink's target.
            append_tar_file(&mut tar, "usr/file", b"replacement");
            let mut header = ::tar::Header::new_ustar();
            header.set_entry_type(::tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o750);
            header.set_uid(42);
            header.set_gid(43);
            header.set_mtime(123);
            tar.append_data(&mut header, "usr", std::io::empty())?;
            let tar = tar.into_inner()?;
            let test_repo = composefs::test::TestRepo::<Sha256HashValue>::new();
            let repo = &test_repo.repo;
            let digest = crate::sha256_content_digest(&tar);
            let (verity, _) = crate::import_layer(repo, &digest, None, &tar[..]).await?;
            let mut fs = FileSystem::new(Stat::uninitialized());
            process_layer(&mut fs, repo, &verity)?;
            assert_eq!(fs.root.stat.st_mode, 0o755);
            let (usr, _) = fs.root.split(OsStr::new("usr/file"))?;
            assert_eq!(usr.stat.st_mode, 0o750);
            assert_eq!(usr.stat.st_uid, 42);
            assert_eq!(usr.stat.st_gid, 43);
            assert_eq!(usr.stat.st_mtim_sec, 123);
            for (name, content) in [("file", &b"replacement"[..]), ("link", &b"original"[..])] {
                let id = usr.leaf_id(OsStr::new(name))?;
                assert!(matches!(
                    &fs.leaf(id).content,
                    LeafContent::Regular(RegularFile::Inline(data)) if data.as_ref() == content
                ));
            }
            fs.transform_for_oci(&OciTransformOptions::default())?;
            fs.fsck()?;
            assert_eq!(fs.root.stat.st_mode, 0o750);
            let mut dump = vec![];
            write_dumpfile(&mut dump, &fs)?;
            if let Some(expected) = &expected {
                assert_eq!(&dump, expected);
            } else {
                expected = Some(dump);
            }
        }
        Ok(())
    }

    #[test]
    fn test_process_entry_whiteout_lower_parents() -> Result<()> {
        for marker in ["usr/parent/.wh.file", "usr/parent/.wh..wh..opq"] {
            for parent in [
                None,
                Some(file_entry("usr/parent")),
                Some(dir_entry("usr/parent")),
            ] {
                let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());
                process_entry(&mut fs, dir_entry("usr"))?;
                if let Some(parent) = parent {
                    process_entry(&mut fs, parent)?;
                }
                let mut before = vec![];
                write_dumpfile(&mut before, &fs)?;
                process_entry(&mut fs, file_entry(marker))?;
                let mut after = vec![];
                write_dumpfile(&mut after, &fs)?;
                assert_eq!(before, after);
            }
        }
        Ok(())
    }

    #[test]
    fn test_process_entry() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        // both with and without leading slash should be supported
        process_entry(&mut fs, dir_entry("/a"))?;
        process_entry(&mut fs, dir_entry("b"))?;
        process_entry(&mut fs, dir_entry("c"))?;
        assert_files(&fs, &["/", "/a", "/b", "/c"])?;

        // add some files
        process_entry(&mut fs, file_entry("/a/b"))?;
        process_entry(&mut fs, file_entry("/a/c"))?;
        process_entry(&mut fs, file_entry("/b/a"))?;
        process_entry(&mut fs, file_entry("/b/c"))?;
        process_entry(&mut fs, file_entry("/c/a"))?;
        process_entry(&mut fs, file_entry("/c/c"))?;
        assert_files(
            &fs,
            &[
                "/", "/a", "/a/b", "/a/c", "/b", "/b/a", "/b/c", "/c", "/c/a", "/c/c",
            ],
        )?;

        // try some whiteouts
        process_entry(&mut fs, file_entry(".wh.a"))?; // entire dir
        process_entry(&mut fs, file_entry("/b/.wh..wh..opq"))?; // opaque dir
        process_entry(&mut fs, file_entry("/c/.wh.c"))?; // single file
        assert_files(&fs, &["/", "/b", "/c", "/c/a"])?;

        Ok(())
    }

    // --- Whiteout-specific tests ---

    #[test]
    fn test_whiteout_file_removes_entry() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/etc"))?;
        process_entry(&mut fs, file_entry("/etc/hosts"))?;
        process_entry(&mut fs, file_entry("/etc/passwd"))?;
        assert_files(&fs, &["/", "/etc", "/etc/hosts", "/etc/passwd"])?;

        // Whiteout hosts — only hosts should be removed
        process_entry(&mut fs, file_entry("/etc/.wh.hosts"))?;
        assert_files(&fs, &["/", "/etc", "/etc/passwd"])?;

        Ok(())
    }

    #[test]
    fn test_whiteout_nonexistent_file_is_noop() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/etc"))?;
        process_entry(&mut fs, file_entry("/etc/hosts"))?;
        assert_files(&fs, &["/", "/etc", "/etc/hosts"])?;

        // Whiteout a file that doesn't exist — should be a no-op
        process_entry(&mut fs, file_entry("/etc/.wh.nosuchfile"))?;
        assert_files(&fs, &["/", "/etc", "/etc/hosts"])?;

        Ok(())
    }

    #[test]
    fn test_whiteout_directory() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/usr"))?;
        process_entry(&mut fs, dir_entry("/usr/local"))?;
        process_entry(&mut fs, file_entry("/usr/local/bin"))?;
        process_entry(&mut fs, dir_entry("/etc"))?;
        assert_files(&fs, &["/", "/etc", "/usr", "/usr/local", "/usr/local/bin"])?;

        // Whiteout the directory /usr/local (removes the entire subtree)
        process_entry(&mut fs, file_entry("/usr/.wh.local"))?;
        assert_files(&fs, &["/", "/etc", "/usr"])?;

        Ok(())
    }

    #[test]
    fn test_whiteout_in_root_directory() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/mydir"))?;
        process_entry(&mut fs, file_entry("/toplevel"))?;
        assert_files(&fs, &["/", "/mydir", "/toplevel"])?;

        // Whiteout in root (no leading dir component)
        process_entry(&mut fs, file_entry("/.wh.toplevel"))?;
        assert_files(&fs, &["/", "/mydir"])?;

        // Also works without leading slash
        process_entry(&mut fs, file_entry(".wh.mydir"))?;
        assert_files(&fs, &["/"])?;

        Ok(())
    }

    #[test]
    fn test_whiteout_in_nested_directory() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/a"))?;
        process_entry(&mut fs, dir_entry("/a/b"))?;
        process_entry(&mut fs, dir_entry("/a/b/c"))?;
        process_entry(&mut fs, file_entry("/a/b/c/deep"))?;
        assert_files(&fs, &["/", "/a", "/a/b", "/a/b/c", "/a/b/c/deep"])?;

        process_entry(&mut fs, file_entry("/a/b/c/.wh.deep"))?;
        assert_files(&fs, &["/", "/a", "/a/b", "/a/b/c"])?;

        Ok(())
    }

    #[test]
    fn test_opaque_whiteout_clears_directory() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/etc"))?;
        process_entry(&mut fs, file_entry("/etc/hosts"))?;
        process_entry(&mut fs, file_entry("/etc/passwd"))?;
        process_entry(&mut fs, file_entry("/etc/resolv.conf"))?;
        assert_files(
            &fs,
            &["/", "/etc", "/etc/hosts", "/etc/passwd", "/etc/resolv.conf"],
        )?;

        // Opaque whiteout — clears all entries in /etc
        process_entry(&mut fs, file_entry("/etc/.wh..wh..opq"))?;
        assert_files(&fs, &["/", "/etc"])?;

        Ok(())
    }

    #[test]
    fn test_opaque_whiteout_then_add_new_entries() -> Result<()> {
        // This is a very common pattern in container images: the layer
        // marks a dir opaque (hiding all lower-layer contents), then
        // adds new entries in the same directory.
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/etc"))?;
        process_entry(&mut fs, file_entry("/etc/old_config"))?;
        process_entry(&mut fs, file_entry("/etc/another_old"))?;
        assert_files(&fs, &["/", "/etc", "/etc/another_old", "/etc/old_config"])?;

        // Opaque whiteout clears everything
        process_entry(&mut fs, file_entry("/etc/.wh..wh..opq"))?;
        assert_files(&fs, &["/", "/etc"])?;

        // Then re-add new entries
        process_entry(&mut fs, file_entry("/etc/new_config"))?;
        process_entry(&mut fs, file_entry("/etc/new_other"))?;
        assert_files(&fs, &["/", "/etc", "/etc/new_config", "/etc/new_other"])?;

        Ok(())
    }

    #[test]
    fn test_multiple_whiteouts_in_single_layer() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/usr"))?;
        process_entry(&mut fs, file_entry("/usr/a"))?;
        process_entry(&mut fs, file_entry("/usr/b"))?;
        process_entry(&mut fs, file_entry("/usr/c"))?;
        process_entry(&mut fs, file_entry("/usr/d"))?;
        assert_files(&fs, &["/", "/usr", "/usr/a", "/usr/b", "/usr/c", "/usr/d"])?;

        // Multiple whiteouts in the same directory
        process_entry(&mut fs, file_entry("/usr/.wh.a"))?;
        process_entry(&mut fs, file_entry("/usr/.wh.c"))?;
        assert_files(&fs, &["/", "/usr", "/usr/b", "/usr/d"])?;

        Ok(())
    }

    #[test]
    fn test_double_whiteout_is_idempotent() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/d"))?;
        process_entry(&mut fs, file_entry("/d/target"))?;
        assert_files(&fs, &["/", "/d", "/d/target"])?;

        // Whiteout the same file twice — the second is a no-op
        process_entry(&mut fs, file_entry("/d/.wh.target"))?;
        assert_files(&fs, &["/", "/d"])?;

        process_entry(&mut fs, file_entry("/d/.wh.target"))?;
        assert_files(&fs, &["/", "/d"])?;

        Ok(())
    }

    #[test]
    fn test_whiteout_unusual_name_dot_wh_dot() -> Result<()> {
        // ".wh..wh." (without trailing "opq") is a whiteout for a file
        // literally named ".wh." — it is NOT an opaque whiteout.
        // The code checks `whiteout == b".wh..opq"` for the complete
        // filename ".wh..wh..opq", so ".wh..wh." won't match.
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/d"))?;
        process_entry(&mut fs, file_entry("/d/real_file"))?;
        assert_files(&fs, &["/", "/d", "/d/real_file"])?;

        // ".wh..wh." is interpreted as a whiteout for the file named ".wh."
        // (strip ".wh." prefix → ".wh." remainder). Since no file named ".wh."
        // exists, it's a no-op. Crucially, it is NOT treated as an opaque
        // whiteout — those require the exact name ".wh..wh..opq".
        process_entry(&mut fs, file_entry("/d/.wh..wh."))?;
        assert_files(&fs, &["/", "/d", "/d/real_file"])?;

        // Note: a tar entry named ".wh." is consumed as a whiteout for "" (empty
        // name), which is effectively a no-op — the file is never stored.
        process_entry(&mut fs, file_entry("/d/.wh."))?;
        assert_files(&fs, &["/", "/d", "/d/real_file"])?;

        Ok(())
    }

    #[test]
    fn test_whiteout_across_multiple_directories() -> Result<()> {
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/a"))?;
        process_entry(&mut fs, dir_entry("/b"))?;
        process_entry(&mut fs, file_entry("/a/file1"))?;
        process_entry(&mut fs, file_entry("/a/file2"))?;
        process_entry(&mut fs, file_entry("/b/file1"))?;
        process_entry(&mut fs, file_entry("/b/file2"))?;
        assert_files(
            &fs,
            &[
                "/", "/a", "/a/file1", "/a/file2", "/b", "/b/file1", "/b/file2",
            ],
        )?;

        // Whiteout file1 in /a and file2 in /b independently
        process_entry(&mut fs, file_entry("/a/.wh.file1"))?;
        process_entry(&mut fs, file_entry("/b/.wh.file2"))?;
        assert_files(&fs, &["/", "/a", "/a/file2", "/b", "/b/file1"])?;

        Ok(())
    }

    #[test]
    fn test_opaque_whiteout_with_subdirectories() -> Result<()> {
        // Opaque whiteout should clear subdirectories too
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/parent"))?;
        process_entry(&mut fs, dir_entry("/parent/child"))?;
        process_entry(&mut fs, file_entry("/parent/child/deep"))?;
        process_entry(&mut fs, file_entry("/parent/sibling"))?;
        assert_files(
            &fs,
            &[
                "/",
                "/parent",
                "/parent/child",
                "/parent/child/deep",
                "/parent/sibling",
            ],
        )?;

        process_entry(&mut fs, file_entry("/parent/.wh..wh..opq"))?;
        assert_files(&fs, &["/", "/parent"])?;

        Ok(())
    }

    #[test]
    fn test_whiteout_then_recreate() -> Result<()> {
        // Delete a file with whiteout, then re-add it in the same layer
        let mut fs = FileSystem::<Sha256HashValue>::new(Stat::uninitialized());

        process_entry(&mut fs, dir_entry("/etc"))?;
        process_entry(&mut fs, file_entry("/etc/config"))?;
        assert_files(&fs, &["/", "/etc", "/etc/config"])?;

        // Whiteout and then re-add
        process_entry(&mut fs, file_entry("/etc/.wh.config"))?;
        assert_files(&fs, &["/", "/etc"])?;

        process_entry(&mut fs, file_entry("/etc/config"))?;
        assert_files(&fs, &["/", "/etc", "/etc/config"])?;

        Ok(())
    }

    /// Table-driven: `create_filesystem` must strip
    /// non-allowlisted xattrs (e.g. host-leaked `security.selinux`) in every
    /// mode, always keep `security.capability`, and keep `user.*` xattrs
    /// only under `KeepUserXattrs` (issue #212 for the base stripping
    /// behavior).
    #[tokio::test]
    async fn test_create_filesystem_filters_xattrs() -> Result<()> {
        use composefs::{generic_tree::XattrFiltering, repository::Repository, test::tempdir};
        use rustix::fs::CWD;
        use std::{cell::Cell, ffi::OsStr, sync::Arc};

        let repo_dir = tempdir();
        let repo_path = repo_dir.path().join("repo");
        let (repo, _) = Repository::<Sha256HashValue>::init_path(
            CWD,
            &repo_path,
            RepositoryConfig::default().set_insecure(),
        )?;
        let repo = Arc::new(repo);

        let layer_str = "\
/ 0 40755 2 0 0 0 0.0 - - -
/etc 0 40755 2 0 0 0 0.0 - - - security.selinux=system_u:object_r:etc_t:s0
/usr 0 40755 2 0 0 0 0.0 - - -
/usr/bin 0 40755 2 0 0 0 0.0 - - -
/usr/bin/foo 12 100755 1 0 0 0 0.0 - test_content - security.selinux=system_u:object_r:bin_t:s0 security.capability=\\x02\\x00\\x00\\x02\\x00\\x20\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00 user.testattr=hello
";

        let image = crate::test_util::create_multi_layer_image(&repo, None, &[layer_str]).await;
        let expected_cap =
            b"\x02\x00\x00\x02\x00\x20\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

        for (mode, keep_user_xattr) in [
            (XattrFiltering::AllowlistOnly, false),
            (XattrFiltering::KeepUserXattrs, true),
        ] {
            let options = composefs::generic_tree::OciTransformOptions { xattrs: mode };
            let fs = create_filesystem(&repo, &image.config_digest, None, &options)?;

            // The OCI tar path must strip non-allowlisted xattrs everywhere
            // in the tree, identically to the mounted-filesystem path.
            let has_selinux = Cell::new(false);
            fs.for_each_stat(|stat| {
                if stat.xattrs.contains_key(OsStr::new("security.selinux")) {
                    has_selinux.set(true);
                }
            });
            assert!(
                !has_selinux.get(),
                "{mode:?}: should have stripped all security.selinux xattrs"
            );

            // Lookup /usr/bin/foo and check security.capability and user.testattr
            let usr_dir = fs.root.get_directory(OsStr::new("usr"))?;
            let bin_dir = usr_dir.get_directory(OsStr::new("bin"))?;
            let leaf_id = bin_dir.leaf_id(OsStr::new("foo"))?;
            let leaf = fs.leaf(leaf_id);

            let cap_val = leaf
                .stat
                .xattrs
                .get(OsStr::new("security.capability"))
                .unwrap_or_else(|| panic!("{mode:?}: security.capability should be preserved"));
            assert_eq!(cap_val.as_ref(), expected_cap, "{mode:?}");

            assert_eq!(
                leaf.stat.xattrs.contains_key(OsStr::new("user.testattr")),
                keep_user_xattr,
                "{mode:?}: user.testattr presence"
            );
        }

        Ok(())
    }
}
