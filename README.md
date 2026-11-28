# OutsideIn

Proof of concept for OutsideIn, an undocumented Windows 11 feature that lets an ordinary process lock other usermode software out of its memory, including anything running as admin. No driver, no admin rights and no code signing needed.

It also shows the way back in. Attaching as a debugger still gets a handle with full memory access, and that doesn't need admin either.

Write-up: [OutsideIn: Locking Admins Out of Your Process on Windows 11, and Getting Back In](https://vespalec.com/blog/outside-in)

## Demo

https://github.com/user-attachments/assets/85684779-e7a2-4579-ac06-98e5da4e294d

## Usage

```
Usage: OutsideIn [--help] {attach,ifeo,probe,run}

Optional arguments:
  -h, --help  shows help message and exits

Subcommands:
  attach     Get into a protected process anyway by attaching as a debugger
  ifeo       Protect every launch of an image name (needs admin)
  probe      Show a process's protection and what you may open
  run        Start a program tamper-protected (no admin needed)
```

For example:

```
OutsideIn run notepad.exe
OutsideIn probe 1234
OutsideIn attach 1234
OutsideIn ifeo on notepad.exe
OutsideIn ifeo off notepad.exe
```

Every command has its own `--help`, like `OutsideIn run --help`.

## Getting back in

`probe` shows every open that touches memory being refused. `attach` ends up with that access anyway:

```
Opening process 34184 the normal way
  VM_READ                    denied by anti-tamper

[INFO] Attached as a debugger using nothing but a SUSPEND_RESUME handle

Process handle from the debug event (access 0x12367b)
  QUERY_LIMITED_INFORMATION  granted
  QUERY_INFORMATION          granted
  TERMINATE                  granted
  SUSPEND_RESUME             not included
  VM_READ                    granted
  VM_WRITE                   granted
  VM_OPERATION               granted
  CREATE_THREAD              granted
  DUP_HANDLE                 granted
  SET_INFORMATION            granted
  WRITE_DAC                  not included

Thread handle from the debug event (access 0x121c7b)
  QUERY_LIMITED_INFORMATION  granted
  QUERY_INFORMATION          granted
  TERMINATE                  granted
  SUSPEND_RESUME             granted
  GET_CONTEXT                granted
  SET_CONTEXT                granted
  SET_INFORMATION            granted
  IMPERSONATE                not included

[INFO] Read "MZ" from the image base at 0x7ff7c3c90000
[INFO] Wrote "OutsideIn" into a new page at 0x21675ba0000 and read it back
[INFO] Detached, pid 34184 keeps running
```

A debugger attach only needs `PROCESS_SUSPEND_RESUME`, and the protection leaves that right to the owning user and to admins. The kernel then opens the process and its thread for the debugger itself, and its own opens skip the anti-tamper check.

`DebugActiveProcess` fails on a protected process because it asks for memory access before it attaches, so a debugger that attaches through it gets refused. `attach` calls `NtDebugActiveProcess` directly.

## What it uses

None of this is in the Windows SDK. The values are from ntoskrnl 10.0.26100.9974.

| What | Value |
|------|-------|
| Process creation attribute | `0x20024`, number 36 (`PsAttributeIsolationConfiguration` in the public symbols) |
| Policy | 28 bytes, see [`Native.hpp`](OutsideIn/Structs/Native.hpp) |
| Registry value | `AntiTamperOptions` (`REG_QWORD`) under the image's IFEO key |
| Token information classes | 53 says if it's protected, 54 to 56 are the app, instance and suite SIDs |
| Status code | `0xC00001C0`, "Access was denied by mandatory access control." |
| Creator's handles | `0x101C01` on the process, `0x101843` on the thread |

## Requirements

Windows 11 24H2 or newer, updated to September 2026 or later.

## Building

Open the folder in Visual Studio 2026 and build, or from a developer prompt:

```
cmake -B out
cmake --build out --config Release
```

## Disclaimer

This is personal research done on my own time. It has nothing to do with my employer and doesn't represent them.

It's here for research and for the people defending against it. I don't condone using it for malware, cheats or anything else malicious, and what you do with it is on you.

## Credit

If you use this code or the technique anywhere (a project, a tool, a post, a video, a talk), credit [svespalec](https://github.com/svespalec) and link back to this repo or the write-up.

## License

[MIT](LICENSE)
