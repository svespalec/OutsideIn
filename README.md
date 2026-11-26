# OutsideIn

Proof of concept for OutsideIn, an undocumented Windows 11 feature that lets an ordinary process lock other usermode software out of its memory, including anything running as admin. No driver, no admin rights and no code signing needed.

Write-up: [OutsideIn: Locking Administrators Out of Your Process on Windows 11](https://vespalec.com/blog/outside-in)

## Demo

![System Informer running as admin failing to read the memory of a protected process](Assets/SystemInformer.png)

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

## Disclaimer

This is personal research done on my own time. It has nothing to do with my employer and doesn't represent them.

It's here for research and for the people defending against it. I don't condone using it for malware, cheats or anything else malicious, and what you do with it is on you.

## Credit

If you use this code or the technique anywhere (a project, a tool, a post, a video, a talk), credit [svespalec](https://github.com/svespalec) and link back to this repo or the write-up.

## License

[MIT](LICENSE)
