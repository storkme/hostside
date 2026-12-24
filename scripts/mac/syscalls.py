#!/usr/bin/env python3
"""syscalls.py SYSCALLS_MASTER: the system calls the gateway may make on a Mac, as `CALLS` in crates/cap-gateway/src/walls.rs has them.

SYSCALLS_MASTER is bsd/kern/syscalls.master of https://github.com/apple-oss-distributions/xnu, at the tag walls.rs names.
Every call that file has, less REFUSED: what Linux's @system-service leaves out, and what starts a program. A number that
the file gives no call is refused too. With --check, says whether walls.rs has the same.
"""
import pathlib
import re
import sys

REFUSED = {
    "programs": "fork vfork execve posix_spawn __mac_execve",
    "@debug": """ptrace kdebug_typefilter pid_suspend pid_resume pid_hibernate pid_shutdown_sockets kas_info proc_trace_log
        stack_snapshot_with_config microstackshot grab_pgo_data task_inspect_for_pid task_read_for_pid debug_syscall_reject
        sys_debug_syscall_reject_config""",
    "@mount": "chroot mount unmount funmount __mac_mount fmount fs_snapshot pivot_root graftdmg ungraftdmg",
    "@clock, @reboot, @swap": "settimeofday adjtime ntp_adjtime reboot sys_panic_with_data usrctl swapon",
    "@privileged and the like": """acct nfssvc getfh fhopen openbyid_np quotactl undelete audit auditon auditctl setauid setaudit_addr
        memorystatus_control socket_delegate system_override vfs_purge sfi_ctl sfi_pidctl coalition sys_coalition_policy_set
        mremap_encrypted persona necp_session_open necp_session_action""",
}
WALLS = pathlib.Path(__file__).resolve().parents[2] / "crates/cap-gateway/src/walls.rs"


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    if len(args) != 1:
        sys.exit(__doc__)
    calls = {}
    for line in pathlib.Path(args[0]).read_text(encoding="utf-8").splitlines():
        m = re.match(r"(\d+)\s+\S+\s+\S+\s+\{\s*[^(]*?(\w+)\s*\(", line)
        if m and m[2] not in ("nosys", "enosys"):
            calls[int(m[1])] = m[2]
    refused = {name for group in REFUSED.values() for name in group.split()}
    if missing := refused - set(calls.values()):
        sys.exit(f"syscalls: not in that file: {sorted(missing)}")
    ranges = []
    for n in sorted(n for n, name in calls.items() if name not in refused):
        if ranges and ranges[-1][1] == n - 1:
            ranges[-1][1] = n
        else:
            ranges.append([n, n])
    text = ", ".join(f"({a}, {b})" for a, b in ranges)
    if "--check" in sys.argv:
        have = re.search(r"const CALLS: &\[\(u32, u32\)\] = &\[(.*?)\];", WALLS.read_text(encoding="utf-8"), re.S)
        same = have and re.findall(r"\d+", have[1]) == re.findall(r"\d+", text)
        sys.exit(0 if same else "syscalls: walls.rs has another list")
    print(text)
    print(f"{len(calls)} calls, {len(refused)} refused, the last is {max(calls)}", file=sys.stderr)


if __name__ == "__main__":
    main()
