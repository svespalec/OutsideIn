#pragma once

//
// Whether this Windows build has the anti-tamper feature at all
//
bool OsiIsFeaturePresent();

//
// The access rights a handle actually ended up with, or 0 if we couldn't ask
//
ACCESS_MASK OsiGrantedAccess(HANDLE Handle);

//
// Full path of a program given as a path, a name on PATH or an App Paths name, empty if it's nowhere
//
std::string OsiFindExecutable(const char* Name);

//
// Opens another process's token for querying, null if we aren't allowed to
//
HANDLE OsiOpenProcessToken(DWORD Pid);

//
// A SID stored in a token as text, or "none" if the token doesn't have one for that class
//
std::string OsiTokenSid(HANDLE Token, TOKEN_INFORMATION_CLASS Class);

//
// Id of the first thread we find in a process, 0 if there isn't one
//
DWORD OsiFirstThread(DWORD Pid);

//
// Turns SeDebugPrivilege on for us, which only works when we're elevated
//
bool OsiEnableDebugPrivilege();

//
// Prints how an open went and closes the handle if we got one, has to come right after the open because it reads the last status
//
void OsiPrintAccess(const char* Name, HANDLE Handle);
