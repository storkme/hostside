//! The bundle's writer and reader against each other: they were written apart, from the format
//! (docs/proposals/0018, §4) alone.

use hostside_agent::bundle_entry::{Entry, Kind};
use hostside_agent::bundle_read::Reader;
use hostside_agent::bundle_write::Writer;
use std::io::Cursor;

fn entry(path: &[u8], kind: Kind) -> Entry {
    Entry { path: path.to_vec(), kind, mode: 0o644, uid: 1000, gid: 1000, mtime: (1_797_976_114, 0), xattrs: vec![] }
}

fn long(n: usize) -> Vec<u8> {
    let mut p = b"work".to_vec();
    while p.len() < n {
        p.push(b'/');
        p.resize((p.len() + 200).min(n), b'n');
    }
    p
}

/// Every kind and every field that has more than one form on the wire, each with its data.
fn entries() -> Vec<(Entry, Vec<u8>)> {
    let file = |p: &[u8], b: &[u8]| (entry(p, Kind::File { size: b.len() as u64, data: vec![(0, b.len() as u64)] }), b.to_vec());
    let bare = |p: &[u8], k: Kind| (entry(p, k), vec![]);
    let mut v = vec![
        bare(b"root", Kind::Dir),
        bare(b"root/etc", Kind::Dir),
        file(b"root/etc/a", b"abc"),
        file(b"root/etc/block", &[7; 512]),
        file(b"root/etc/big", &vec![9; 100_001]),
        bare(b"root/etc/hard", Kind::Hardlink(b"root/etc/a".to_vec())),
        bare(b"root/etc/gone", Kind::Whiteout),
        bare(b"work", Kind::Dir),
        bare(b"work/empty", Kind::File { size: 0, data: vec![] }),
        bare(b"work/hole", Kind::File { size: 1 << 20, data: vec![] }),
        bare(b"work/fifo", Kind::Fifo),
        bare(b"work/up", Kind::Symlink(b"../../etc/passwd".to_vec())),
        bare(b"work/far", Kind::Symlink(vec![b'l'; 4000])),
        bare(b"work/new\nline \xff=%", Kind::Dir),
    ];
    // Block-aligned, so the segments come back as they went in: 30 of them, a hole at the end.
    let data: Vec<_> = (0..30).map(|i| (i * 4096, 512)).collect();
    v.push((entry(b"work/sparse", Kind::File { size: 1 << 20, data }), vec![b's'; 30 * 512]));
    let g = 1u64 << 30;
    v.push((entry(b"work/disk", Kind::File { size: 20 * g, data: vec![(0, 512), (9 * g, 1024)] }), vec![b'd'; 1536]));
    for (i, mtime) in [(0, 1), (-1, 500_000_000), (-7, 0), (1 << 34, 999_999_999)].into_iter().enumerate() {
        let mut e = entry(format!("work/time{i}").as_bytes(), Kind::Dir);
        e.mtime = mtime;
        v.push((e, vec![]));
    }
    let mut e = entry(b"root/etc/attrs", Kind::Dir);
    (e.uid, e.gid, e.mode) = (u32::MAX - 1, 1 << 21, 0o7777);
    e.xattrs = vec![
        (b"security.capability".to_vec(), vec![1, 0, 0, 2, 10, 0, 0, 0, b'\n', b'=']),
        (b"trusted.overlay.opaque".to_vec(), b"y".to_vec()),
        (b"user.50%=half %3D".to_vec(), vec![]),
        (b"user.most".to_vec(), vec![b'\n'; 64 * 1024]),
    ];
    v.push((e, vec![]));
    for n in [100, 101, 156, 255] {
        let p = long(n);
        for (i, _) in p.iter().enumerate().skip(5).filter(|(_, b)| **b == b'/') {
            if !v.iter().any(|(e, _)| e.path == p[..i]) {
                v.push(bare(&p[..i], Kind::Dir));
            }
        }
        if !v.iter().any(|(e, _)| e.path == p) {
            v.push(bare(&p, Kind::Dir));
        }
    }
    v
}

fn bundle(entries: &[(Entry, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = Writer::new(&mut out, br#"{"format":1,"recorded":{"sandbox":"sw-a-1"},"labels":{}}"#).unwrap();
    for (e, data) in entries {
        w.append(e, &mut Cursor::new(data)).unwrap_or_else(|err| panic!("{:?}: {err}", String::from_utf8_lossy(&e.path)));
    }
    let done = w.finish().unwrap();
    assert_eq!((done.entries, done.compressed_bytes), (entries.len() as u64, out.len() as u64));
    out
}

#[test]
fn what_the_writer_writes_the_reader_gives_back() {
    let sent = entries();
    let bytes = bundle(&sent);
    let mut r = Reader::new(&bytes[..], 1 << 40).unwrap();
    assert_eq!(r.manifest()["recorded"]["sandbox"], "sw-a-1");
    for (e, data) in &sent {
        let name = String::from_utf8_lossy(&e.path).into_owned();
        let got = r.next().unwrap_or_else(|err| panic!("{name:?}: {err}")).unwrap();
        assert_eq!(&got, e, "{name:?}");
        let (mut read, mut buf) = (Vec::new(), [0; 7000]);
        loop {
            let n = r.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            read.extend_from_slice(&buf[..n]);
        }
        assert!(&read == data, "{name:?}: {} bytes for {}", read.len(), data.len());
    }
    assert!(r.next().unwrap().is_none());
    assert_eq!(r.finish().unwrap().entries, sent.len() as u64);
}

/// Segments that are not whole blocks come back widened to blocks, with the same contents.
#[test]
fn unaligned_segments_keep_the_files_contents() {
    let segments: Vec<(u64, u64)> = (0..50).map(|i| (i * 1500 + 3, 700)).collect();
    let data: Vec<u8> = (0..50 * 700).map(|i| (i % 251) as u8 + 1).collect();
    let size = 80_001;
    let fill = |segments: &[(u64, u64)], data: &[u8]| {
        let (mut file, mut at) = (vec![0u8; size], 0);
        for &(off, len) in segments {
            file[off as usize..(off + len) as usize].copy_from_slice(&data[at..at + len as usize]);
            at += len as usize;
        }
        assert_eq!(at, data.len());
        file
    };
    let bytes = bundle(&[(entry(b"work", Kind::Dir), vec![]), (entry(b"work/f", Kind::File { size: size as u64, data: segments.clone() }), data.clone())]);
    let mut r = Reader::new(&bytes[..], 1 << 30).unwrap();
    r.next().unwrap();
    let Kind::File { size: got_size, data: got } = r.next().unwrap().unwrap().kind else { panic!("a file") };
    assert_eq!(got_size, size as u64);
    let (mut read, mut buf) = (Vec::new(), [0; 999]);
    while let n @ 1.. = r.read_data(&mut buf).unwrap() {
        read.extend_from_slice(&buf[..n]);
    }
    assert!(fill(&got, &read) == fill(&segments, &data));
    assert!(r.next().unwrap().is_none());
    r.finish().unwrap();
}

/// The program itself, both ways over its sockets: a workspace packed, unpacked and applied.
#[test]
fn a_workspace_goes_through_the_program_and_back() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("hb-{}", std::process::id()));
    let (upper, work, sb) = (dir.join("upper"), dir.join("work"), dir.join("new/.sb"));
    for d in ["upper/etc", "work/sandbox", "work/.sb/cmd", "new/.sb/root/upper", "new/.sb/root/work", "new/sandbox"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    std::fs::write(upper.join("etc/installed"), "by hand").unwrap();
    std::fs::write(work.join("sandbox/notes"), vec![b'n'; 300_000]).unwrap();
    std::fs::write(work.join(".sb/cmd/c-1"), "the old host's").unwrap();
    std::fs::write(dir.join("new/sandbox/fresh"), "a new sandbox's own").unwrap();
    let start = |args: &[&std::ffi::OsStr], sock: &std::path::Path| {
        let child = Command::new(env!("CARGO_BIN_EXE_hostside-bundle")).args(args).arg("--socket").arg(sock).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        for _ in 0..500 {
            if let Ok(s) = UnixStream::connect(sock) {
                return (child, s);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("no socket: {:?}", child.wait_with_output());
    };
    let manifest = r#"{"format":1,"recorded":{"sandbox":"sw-dev-4","exported_at":"2026-12-22T21:00:00Z"},"labels":{}}"#;
    let (child, mut s) = start(&["pack".as_ref(), "--upper".as_ref(), upper.as_os_str(), "--work".as_ref(), work.as_os_str(), "--manifest".as_ref(), manifest.as_ref()], &dir.join("p/s"));
    let mut bundle = Vec::new();
    s.read_to_end(&mut bundle).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let line: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(line["bytes"], bundle.len());
    assert!(!dir.join("p").exists(), "the socket's directory is gone");

    let (import, size) = (sb.join("import"), bundle.len().to_string());
    let unpack = |sock: &str| start(&["unpack".as_ref(), "--into".as_ref(), import.as_os_str(), "--size".as_ref(), size.as_ref()], &dir.join(sock));
    // Cut one byte short: refused, and no marker.
    let (child, mut s) = unpack("u1/s");
    s.write_all(&bundle[..bundle.len() - 1]).unwrap();
    drop(s);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success() && !import.join(".applied").exists(), "{out:?}");
    std::fs::remove_dir_all(&import).unwrap();
    // Whole, with this half never ended: it does not wait for an end.
    let (child, mut s) = unpack("u2/s");
    s.write_all(&bundle).unwrap();
    let out = child.wait_with_output().unwrap();
    drop(s);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let new = std::fs::File::open(dir.join("new")).unwrap().into();
    let done = hostside_agent::bundle_apply::apply(&std::fs::File::open(&sb).unwrap().into(), &new).unwrap();
    assert_eq!(done, hostside_agent::bundle_apply::Applied::Done);
    assert_eq!(std::fs::read_to_string(sb.join("root/upper/etc/installed")).unwrap(), "by hand");
    assert_eq!(std::fs::read(dir.join("new/sandbox/notes")).unwrap(), vec![b'n'; 300_000]);
    assert!(!dir.join("new/sandbox/fresh").exists() && !sb.join("cmd").exists() && !import.exists());
    let receipt: serde_json::Value = serde_json::from_slice(&std::fs::read(sb.join("imported")).unwrap()).unwrap();
    assert_eq!(receipt, serde_json::json!({"sandbox": "sw-dev-4", "exported_at": "2026-12-22T21:00:00Z"}));
    std::fs::remove_dir_all(&dir).unwrap();
}
