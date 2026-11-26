#pragma once
#include <Windows.h>

//
// The access rights a handle actually ended up with, or 0 if we couldn't ask
//
ACCESS_MASK OsiGrantedAccess(HANDLE Handle);
