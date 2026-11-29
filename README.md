# OutsideIn

This is the proof of concept for my post: [Windows 11 Quietly Added a Way to Lock Admins Out of Your Process, and I Broke It](https://vespalec.com/blog/outside-in).

**OutsideIn** is an undocumented Windows 11 feature that lets an ordinary process lock other usermode software out of its memory, including anything running as admin. It doesn't need a driver, admin rights or code signing, all it takes is one extra attribute at process creation. The protection also blocks window messages and simulated input from other processes.

I did manage to get around it though. You can still attach to a protected process as a debugger with nothing but a `PROCESS_SUSPEND_RESUME` handle, and the kernel then gives you a new handle with full memory access. You don't need admin for any of it. `attach` does this for you, and `run --harden` closes the hole again with a DACL.

## Demo

https://github.com/user-attachments/assets/f65ba220-f219-49ec-bb6a-c9c1ecd31ef0

## Usage

```
OutsideIn run <program> [arguments...]   start a program tamper-protected (no admin needed)
OutsideIn probe <pid>                    show a process's protection and what you may open
OutsideIn attach <pid>                   get in anyway by attaching as a debugger
OutsideIn ifeo on|off <image.exe>        protect every launch of an image name (needs admin)
```

`run` probes the new process right after starting it, so you can see exactly what the kernel refuses. `--no-probe` skips that, and `--harden` also takes `PROCESS_SUSPEND_RESUME` out of its DACL so `attach` stops working on it. Every command has its own `--help` too.

## Requirements

Windows 11 24H2 or newer, updated to September 2026 or later.

Most of what it uses isn't in the Windows SDK, and the rest only since September 2026, so the definitions are all in [`Native.hpp`](OutsideIn/Structs/Native.hpp). The values are from ntoskrnl 10.0.26100.9974.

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

If you use this code or the technique anywhere, please credit [svespalec](https://github.com/svespalec) and link back to this repo or the write-up.

## License

[MIT](LICENSE)
