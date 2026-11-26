# OutsideIn

Proof of concept for OutsideIn, an undocumented Windows 11 feature that lets an ordinary process lock other usermode software out of its memory, including anything running as admin. No driver, no admin rights and no code signing needed.

![System Informer running as admin failing to read the memory of a protected process](Assets/SystemInformer.png)

Write-up: [OutsideIn: Locking Administrators Out of Your Process on Windows 11](https://vespalec.com/blog/outside-in)

## Usage

```
OutsideIn run <program> [arguments...]   start a program tamper-protected (no admin needed)
OutsideIn probe <pid>                    show a process's protection and what you may open
OutsideIn ifeo on|off <image.exe>        protect every launch of an image name (needs admin)
```

## Requirements

Windows 11 24H2 or newer, updated to September 2026 or later.

## Building

Open the folder in Visual Studio 2026 and build, or from a developer prompt:

```
cmake -B out
cmake --build out --config Release
```
