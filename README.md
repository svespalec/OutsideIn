# OutsideIn

This is the proof of concept for my post, [OutsideIn: Locking Admins Out of Your Windows 11 Process, and Getting Back In](https://vespalec.com/blog/outside-in).

OutsideIn is an undocumented Windows 11 feature that lets an ordinary process lock other usermode software out of its memory, including anything running as admin. It doesn't need a driver, admin rights or code signing, all it takes is one extra attribute at process creation. The protection also blocks window messages, hooks and simulated input from other processes.

I did manage to get around it though! Attaching as a debugger still gets you a handle with full memory access, and that doesn't need admin either. `attach` does that, and `run --harden` closes the hole again with a DACL.

## Demo

https://github.com/user-attachments/assets/f65ba220-f219-49ec-bb6a-c9c1ecd31ef0

## Usage

```
OutsideIn run <program> [arguments...]   start a program tamper-protected (no admin needed)
OutsideIn probe <pid>                    show a process's protection and what you may open
OutsideIn attach <pid>                   get in anyway by attaching as a debugger
OutsideIn ifeo on|off <image.exe>        protect every launch of an image name (needs admin)
```

`run` probes the new process right after starting it, so you can see exactly what the kernel refuses. `--no-probe` skips that, and `--harden` is explained [further down](#closing-it-again). Every command has its own `--help` too.

## Getting back in

`probe` shows every open that touches memory being refused, and `attach` ends up with that access anyway. This is from an unelevated prompt, with the thread handle's list cut out to keep it short:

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

[INFO] Read "MZ" from the image base at 0x7ff7c3c90000
[INFO] Wrote "OutsideIn" into a new page at 0x21675ba0000 and read it back
[INFO] Detached, pid 34184 keeps running
```

A debugger attach only needs `PROCESS_SUSPEND_RESUME`, and the protection leaves that right to the owning user and to admins. The kernel then opens the process and its first thread for the debugger, and the kernel's own opens skip the anti-tamper check.

Normal debuggers do get refused, but only because `DebugActiveProcess` asks for memory access before it attaches, so `attach` calls `NtDebugActiveProcess` directly.

## Closing it again

`run --harden` also gives the new process a DACL that only leaves its own user query, terminate and wait. Without `PROCESS_SUSPEND_RESUME` there's no handle to attach with:

```
[ERROR] Pid 33160 won't give out SUSPEND_RESUME, so there's no handle to attach with
```

Normally a DACL like that is worth nothing, because the owner of a process can always open it with `WRITE_DAC` and write a new one. On a protected process that open gets refused by the anti-tamper check, so the DACL sticks, and an elevated prompt gets refused the same way.

Whoever starts the process still gets a handle with `PROCESS_SUSPEND_RESUME` back though, and SYSTEM has to keep full access or the process won't start, so `attach` still works from a SYSTEM prompt.

## Requirements

Windows 11 24H2 or newer, updated to September 2026 or later.

None of what it uses is in the Windows SDK, so the definitions are all in [`Native.hpp`](OutsideIn/Structs/Native.hpp). The values are from ntoskrnl 10.0.26100.9974.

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

If you use this code or the technique anywhere, credit [svespalec](https://github.com/svespalec) and link back to this repo or the write-up.

## License

[MIT](LICENSE)
