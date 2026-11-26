#include "Utils.hpp"
#include <winternl.h>

#pragma comment(lib, "ntdll.lib")

ACCESS_MASK OsiGrantedAccess(HANDLE Handle)
{
	PUBLIC_OBJECT_BASIC_INFORMATION Info{};

	if (NT_SUCCESS(NtQueryObject(Handle, ObjectBasicInformation, &Info, sizeof(Info), nullptr)))
	{
		//
		// This is the access the kernel actually gave us on the handle
		//
		return Info.GrantedAccess;
	}

	return 0;
}
