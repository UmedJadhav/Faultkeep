#![no_main]

use faultkeep_agent::artifact_download::{
    ArchiveMember, ArchiveMemberKind, ArchivePolicy,
};
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeSet, path::PathBuf};

fuzz_target!(|data: &[u8]| {
    let split = data.len().min(1024);
    let path = String::from_utf8_lossy(&data[..split]);
    let kind = match data.last().copied().unwrap_or_default() % 7 {
        0 => ArchiveMemberKind::File,
        1 => ArchiveMemberKind::Directory,
        2 => ArchiveMemberKind::Symlink,
        3 => ArchiveMemberKind::Hardlink,
        4 => ArchiveMemberKind::Device,
        5 => ArchiveMemberKind::Fifo,
        _ => ArchiveMemberKind::Socket,
    };
    let member = ArchiveMember {
        path: PathBuf::from(path.as_ref()),
        kind,
        link_target: Some(PathBuf::from(path.as_ref())),
        expanded_size: data.len() as u64,
        mode: u32::from(data.first().copied().unwrap_or_default()),
        uid: 0,
        gid: 0,
    };
    let policy = ArchivePolicy {
        maximum_files: 16,
        maximum_file_bytes: 1_048_576,
        maximum_expanded_bytes: 4_194_304,
        expected_uid: 0,
        expected_gid: 0,
        case_insensitive_paths: true,
        reserved_paths: BTreeSet::new(),
    };
    let _ = policy.validate(&[member]);
});
