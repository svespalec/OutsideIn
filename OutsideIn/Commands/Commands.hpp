#pragma once

//
// One function per command. Each returns whether it worked, and that result becomes the exit code
//

//
// Starts a program with the anti-tamper attribute. Harden also removes SUSPEND_RESUME from its DACL, and Probe runs the probe on it afterwards
//
bool OsiRun(const std::vector<std::string>& Command, bool Harden, bool Probe);

//
// Prints whether a process is tamper protected, then tries every access right on it and on its first thread to show which ones we still get
//
bool OsiProbe(DWORD Pid);

//
// Sets or removes AntiTamperOptions for an image name, which protects every launch of that image
//
bool OsiIfeo(bool Enable, std::string_view Image);

//
// Attaches to a protected process as a debugger, then uses the handles from the attach to read and write that process's memory
//
bool OsiAttach(DWORD Pid);