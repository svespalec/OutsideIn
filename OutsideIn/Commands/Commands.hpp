#pragma once

//
// One function per command, they return whether it worked and that turns into the exit code
//

//
// Starts a program with the anti-tamper attribute, Harden takes SUSPEND_RESUME out of its DACL as well and Probe probes it afterwards
//
bool OsiRun(const std::vector<std::string>& Command, bool Harden, bool Probe);

//
// Prints if a process is tamper protected, then tries every right on it and its first thread to show what we still get
//
bool OsiProbe(DWORD Pid);

//
// Sets or removes AntiTamperOptions for an image name, which is what protects every launch of it
//
bool OsiIfeo(bool Enable, std::string_view Image);

//
// Attaches to a protected process as a debugger and uses the handles that come with it to read and write its memory
//
bool OsiAttach(DWORD Pid);
