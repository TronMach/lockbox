# Heavy-load gate: the steps for JohnMark's PC

Milestone 6's gate (plan.md section 6) must pass before any real files go
into Lockbox. The parts a CI machine can run are in the "Heavy load
(Windows)" job (see STATUS.md for what it covers and its results). What's
left needs his PC, because his PC is where the crashes happened: OpenBook's
own build and tests inside a vault, an overnight soak with locking on a
timer, and a hard reset in the middle of writes.

Use **test vaults only**. Nothing here touches his real files, and nothing
should be moved out of File Lock Pro yet (that's milestone 9).

## 0. Before starting

- [ ] The PC has been restarted since GiliSoft File Lock Pro was uninstalled
      (its driver, FileLock.sys, was the cause of 7 of the 8 blue screens).
      Then the 3 leftovers are removed. Run the soak only after that, so a
      blue screen during the soak points at Lockbox or WinFsp, not GiliSoft.
- [ ] WinFsp 2.1 (2025) is installed from https://winfsp.dev/rel/ (the
      default "Core" feature is enough).
- [ ] Rust is installed (`rustup`, stable) and LLVM is installed for
      `winfsp-sys` (`winget install LLVM.LLVM`, then
      `setx LIBCLANG_PATH "C:\Program Files\LLVM\bin"` and a new terminal).
- [ ] Lockbox is cloned, on the milestone 6 branch or later, and built:

      cd C:\src\lockbox
      cargo build --release --locked -p lockbox-cli

- [ ] A folder for the tests that is **not** excluded from antivirus, on a
      disk with 20 GB free, e.g. `C:\LockboxTest`. (OpenBook's own checkout
      is excluded from antivirus; the vault deliberately isn't, as real
      vaults won't be.)
- [ ] Note the time, so new Event Log entries and dumps are easy to find.

## 1. The CI load test, on his PC (about 30 minutes)

The same script CI runs: git and a cargo build inside a vault, compared with
a plain folder, then lock, verify, extract and compare every byte.

    pwsh tools\load-test.ps1 -Lockbox target\release\lockbox.exe -Work C:\LockboxTest\load -Source C:\src\lockbox -Drive V:

Pass: it ends with "Load test passed." Keep the timing table it prints.

Then the same at the vault's own folder (no `-Drive`, and a new `-Work`
folder). This used to fail at `cargo build` ("externally altered", error
1006), which was put down to folder mounts; it was really a `MAX_PATH`
limit in `fsutil::replace`, fixed 2026-12-12 (see STATUS.md, milestone 6),
so both ways should now pass. If error 1006 comes back, it means a stored
path got past the limit again: say what the vault's own path was, since its
length decides where the boundary falls.

    pwsh tools\load-test.ps1 -Lockbox target\release\lockbox.exe -Work C:\LockboxTest\load-folder -Source C:\src\lockbox

## 2. Kill tests and the exerciser, on his PC (about 20 minutes)

    $env:LOCKBOX_REQUIRE_WINFSP = "1"
    $env:LOCKBOX_KILL_ROUNDS = "50"
    cargo test --release --locked -p lockbox-cli --test load -- --ignored --nocapture
    $env:LOCKBOX_EXERCISE_STEPS = "20000"; $env:LOCKBOX_EXERCISE_SEED = "random"
    cargo test --release --locked -p lockbox-mount --test exerciser -- --nocapture

Pass: both say `test result: ok`. If the exerciser fails, the message names
the seed and step; keep it (run again with that `LOCKBOX_EXERCISE_SEED` to
repeat it).

## 3. OpenBook inside a vault (about an hour)

This is the exact load that crashed the PC.

1. Make a test vault and open it:

       $env:LOCKBOX_CONFIG_DIR = "C:\LockboxTest\config"   # optional: keeps test settings apart
       mkdir C:\LockboxTest\OpenBook
       target\release\lockbox.exe lock C:\LockboxTest\OpenBook
       target\release\lockbox.exe unlock C:\LockboxTest\OpenBook --at-folder

   Leave that window open (it shows the vault at `C:\LockboxTest\OpenBook`).
   Since milestone 7 a vault opens on a drive letter unless `--at-folder`
   (or `lockbox vaults open-at <vault> folder`) asks for its folder.
   If a build in step 2 fails at the folder (a path error, or "externally
   altered"), lock it, open it with `--drive O:` added, use `O:\` in place
   of the folder below, and write down that the folder failed.
2. In a second window:

       cd C:\LockboxTest\OpenBook
       git clone C:\src\openbook openbook
       cd openbook
       git status; git log --oneline -5
       dotnet build
       powershell -File tools/run-tests.ps1 -Filter "FullyQualifiedName~Ledger" -NoBuild
       powershell -File tools/run-tests.ps1 -Changed -NoBuild

   Then a full SQLite suite, as OpenBook's CLAUDE.md asks (about 15
   minutes outside a vault):

       powershell -File tools/run-tests.ps1 -NoBuild

3. Compare with the same commands in `C:\src\openbook` (results and times).
4. Close it: `target\release\lockbox.exe lock C:\LockboxTest\OpenBook`
   (from a window whose current folder is outside the vault). If it says
   files are in use, run `dotnet build-server shutdown` and lock again, and
   write down that it happened.
5. `target\release\lockbox.exe verify C:\LockboxTest\OpenBook.lockbox`

Pass: the same test results as outside the vault, no blue screen, `verify`
says the vault is intact, and the first window printed no "couldn't be
saved" or "damaged" lines.

## 4. Overnight soak (8 hours or more)

    pwsh tools\soak.ps1 -Lockbox C:\src\lockbox\target\release\lockbox.exe -Work C:\LockboxTest\soak -OpenBookRepo C:\src\openbook -TestFilter "FullyQualifiedName~Ledger" -Hours 9 -LockEveryMinutes 20

Add `-Drive O:` if section 3 needed a drive letter.

It makes its own test vault with OpenBook inside, then loops: open the
vault, git checkouts, `dotnet build`, OpenBook's tests (through its own
`run-tests.ps1`), lock when the 20-minute timer fires even if work is still
running (as the tray's auto-lock will), `lockbox verify`, and a check for
new minidumps and new BugCheck, WinFsp, NTFS, disk or Kernel-Power errors
in the System log. It stops at the first problem. Logs:
`C:\LockboxTest\soak\soak.log` and `soak.csv` (one line per cycle).

Before going to bed: the PC must not sleep (Settings, System, Power: Sleep
"Never" while plugged in, for that night), and Windows Update shouldn't
restart it (pause updates for a day).

## 5. Hard reset in the middle of writes (optional, needs Hyper-V)

The kill tests stop `lockbox.exe`; a hard reset also loses whatever Windows
hadn't written to disk. That needs a virtual machine, so the reset doesn't
hit his PC. Steps (Windows 11 Pro, Hyper-V enabled):

1. Make a VM from Microsoft's Windows development image (Hyper-V Manager,
   Quick Create), with a checkpoint-free disk of 80 GB.
2. In the VM: install WinFsp, copy `lockbox.exe` in, make a test vault, and
   start a writer loop inside the open vault, e.g.

       target\release\lockbox.exe unlock C:\T\Busy --at-folder
       # second window:
       while ($true) { 1..50 | % { [IO.File]::WriteAllBytes("C:\T\Busy\f$_.bin", (New-Object byte[] (Get-Random -Max 8MB))) } }

3. From the host, at a random moment: `Stop-VM -Name LockboxTest -TurnOff`
   (a hard power-off), then `Start-VM -Name LockboxTest`.
4. In the VM after it starts: `lockbox lock C:\T\Busy` (removes the stale
   mount point), `lockbox verify C:\T\Busy.lockbox`, `lockbox unlock
   C:\T\Busy --at-folder` and read every file.
5. Repeat 20 times or more.

Pass: `verify` never reports damage, and every file reads (each is the
version before or after the last write, never a mix).

## 6. Watching during and after

- Blue screens: `C:\Windows\Minidump` (new `.dmp` files), and
  `Get-WinEvent -FilterHashtable @{LogName='System'; Id=1001; StartTime=(Get-Date).AddDays(-1)}`.
- Driver and disk errors:
  `Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=(Get-Date).AddDays(-1)} | Format-Table TimeCreated, ProviderName, Id, Message -Wrap`
- Reliability Monitor (`perfmon /rel`) shows crashes by day at a glance.

## Pass bar (plan.md section 6)

Zero data loss, zero refusals of good data, no blue screens, through all of
the above. Send back: the load test's timing table, the soak's
`soak.csv` and `soak.log`, and any dump or event the checks found.
