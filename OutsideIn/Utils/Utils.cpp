#include "Utils.hpp"
#include <sddl.h>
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

HANDLE OsiOpenProcessToken(DWORD Pid)
{
	HANDLE Token = nullptr;

	if (const HANDLE Process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, Pid))
	{
		//
		// Limited query is all this takes, and that stays open to everyone even on a protected process
		//
		OpenProcessToken(Process, TOKEN_QUERY, &Token);
		CloseHandle(Process);
	}

	return Token;
}

std::string OsiTokenSid(HANDLE Token, TOKEN_INFORMATION_CLASS Class)
{
	//
	// These classes hand back a pointer followed by the SID it points to
	//
	struct
	{
		PSID Sid;
		BYTE Data[SECURITY_MAX_SID_SIZE];
	} Info{};

	DWORD Length = 0;
	char* Text = nullptr;

	if (!GetTokenInformation(Token, Class, &Info, sizeof(Info), &Length) || !Info.Sid || !ConvertSidToStringSidA(Info.Sid, &Text))
		return "none";

	const std::string Sid = Text;
	LocalFree(Text);

	return Sid;
}
