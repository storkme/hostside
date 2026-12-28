hostside runs untrusted code in microVMs on somebody's own machine, and decides what that code may reach. The diff alone isn't enough: read the code it touches and what uses it, and run the tests, or a small case of your own, wherever that would settle a doubt.

What matters here, most of all first:

- **A wall that got thinner.** Say who the attacker is (code in a guest, or a client of the socket) and what they control, and look for what the change lets them do that they couldn't: reach a host, another client's sandbox, a key, or the host's own files or memory. A check that was moved, or that now runs after what it protects, counts.
- **A guest that can hold the host up:** a wait without a limit, a read without a size, a lock kept over a call to a guest, a table that only grows.
- **Something lost or done twice** when a process ends between two steps, or two calls come at once. After a restart the broker's table and the runner's must still agree.
- **A contract that says one thing and does another.** SPEC.md is the contract. A field, limit or setting that can't be honoured is refused, never accepted and ignored. A new or changed API field, setting, default or error code that the pull request doesn't say was asked for is the owner's to decide: say so.
- **A claim that isn't checked.** A comment or a document that gives a reason ("because the runner does X") has to be true in the code.
- **A test that proves nothing.** Undo the change it is for: it has to fail.

How the Rust tests run (`cargo test --workspace` in `test.yml` and in `scripts/ci_local.sh`), which a change to a test has to fit:

- `test.yml` has about 4 cores and as little as 4 GiB. It runs on GitHub's runners, or on a runner of the project's own, where each job is a new VM that is deleted afterwards, with the toolchain and the dependencies already built. So no test may need what an earlier run left behind, and none may be hurt by it. The machine under it is shared, and can be several times slower than usual.
- The test binaries run side by side (`scripts/tests_side_by_side.py`), and the tests of a binary do too. So a test has files, sockets, ports and directories of its own, and changes nothing that others can see.
- **A test waits for the thing itself, never for a time.** One that sleeps and then looks, or that fails if something took longer than usual, will fail on a busy machine with nothing wrong. Where a time is what is tested, the limit leaves room for a machine ten times slower. A time in the test that is itself waited out in full makes every run longer: over two or three seconds needs a reason.
- The slowest binary sets the length of the run. A new slow test belongs in a binary of its own, or should wait for less.
- These tests need no network, KVM, root or real hostside. (`macos.yml` also runs a few as root, and `release.yml` starts a real one with KVM.)
- No check or test is dropped, skipped or loosened to gain time unless the pull request says so and why. A job that gathers the results of others fails when one of them was skipped or cancelled, too.
- A check outside this repository reads step names in `test.yml` (its top comment has them): renaming one, or moving it to another job, has to be said.

Say of each finding how it would come about in real use. Hold the change up for what could really happen, and for anything that weakens a wall, however rare. What is possible only in theory may be listed, but doesn't hold it up. No matters of taste, style or naming.
