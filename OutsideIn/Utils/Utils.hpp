#pragma once

#include <string>
#include <Windows.h>

//
// The access rights a handle actually ended up with, or 0 if we couldn't ask
//
ACCESS_MASK OsiGrantedAccess(HANDLE Handle);

//
// Full path of a program given as a path, a name on PATH or an App Paths name, empty if it's nowhere
//
std::string OsiFindExecutable(const char* Name);
