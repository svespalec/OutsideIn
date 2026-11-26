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

std::string OsiFindExecutable(const char* Name)
{
	char Path[MAX_PATH]{};

	if (SearchPathA(nullptr, Name, ".exe", MAX_PATH, Path, nullptr))
	{
		//
		// It was either a real path or something on PATH
		//
		return Path;
	}

	const std::string Key = std::string("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\") + Name;

	for (const HKEY Root : { HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE })
	{
		DWORD Size = sizeof(Path);

		if (RegGetValueA(Root, Key.c_str(), nullptr, RRF_RT_REG_SZ, nullptr, Path, &Size) == ERROR_SUCCESS)
		{
			//
			// App Paths is how stuff like notepad++.exe gets found without its folder being on PATH
			//
			return Path;
		}
	}

	return {};
}

char* OsiSkipArguments(char* CommandLine, int Count)
{
	for (; Count > 0; --Count)
	{
		bool Quoted = false;

		//
		// An argument runs until the first space that isn't inside quotes
		//
		while (*CommandLine && (Quoted || (*CommandLine != ' ' && *CommandLine != '\t')))
		{
			if (*CommandLine == '"')
				Quoted = !Quoted;

			++CommandLine;
		}

		while (*CommandLine == ' ' || *CommandLine == '\t')
			++CommandLine;
	}

	return CommandLine;
}
