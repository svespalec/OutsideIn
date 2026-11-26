# OutsideIn

Proof of concept for OutsideIn, an undocumented Windows 11 feature that lets an ordinary process lock other usermode software out of its memory, including anything running as admin. No driver, no admin rights and no code signing needed.

![System Informer running as admin failing to read the memory of a protected process](Assets/SystemInformer.png)

Write-up: [OutsideIn: Locking Administrators Out of Your Process on Windows 11](https://vespalec.com/blog/outside-in)

## Usage

```
Usage: OutsideIn [--help] {ifeo,probe,run}

Optional arguments:
  -h, --help  shows help message and exits

Subcommands:
  ifeo       Protect every launch of an image name (needs admin)
  probe      Show a process's protection and what you may open
  run        Start a program tamper-protected (no admin needed)
```

For example:

```
OutsideIn run notepad.exe
OutsideIn probe 1234
OutsideIn ifeo on notepad.exe
OutsideIn ifeo off notepad.exe
```

Every command has its own `--help`, like `OutsideIn run --help`.

## Requirements

Windows 11 24H2 or newer, updated to September 2026 or later.

## Building

Open the folder in Visual Studio 2026 and build, or from a developer prompt:

```
cmake -B out
cmake --build out --config Release
```
