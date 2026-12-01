#include "Utils.hpp"
#include "../Structs/Native.hpp"

#pragma comment(lib, "ntdll.lib")

bool OsiIsFeaturePresent()
{
	ULONG Protected = 0;
	DWORD Length = 0;

	//
	// Builds without the feature don't know this token class, so asking about our own token is enough to tell if the feature exists
	//
	return GetTokenInformation(GetCurrentProcessToken(), TokenIsTamperProtected, &Protected, sizeof(Protected), &Length);
}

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
		// Limited query is all this takes, and that stays open to everyone even on a protected process!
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

DWORD OsiFirstThread(DWORD Pid)
{
	const HANDLE Snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);

	if (Snapshot == INVALID_HANDLE_VALUE)
		return 0;

	THREADENTRY32 Entry{};
	Entry.dwSize = sizeof(Entry);

	DWORD Tid = 0;

	//
	// The snapshot holds every thread on the system, we just walk until one belongs to our process
	//
	for (BOOL More = Thread32First(Snapshot, &Entry); More && !Tid; More = Thread32Next(Snapshot, &Entry))
	{
		if (Entry.th32OwnerProcessID == Pid)
			Tid = Entry.th32ThreadID;
	}

	CloseHandle(Snapshot);

	return Tid;
}

bool OsiEnableDebugPrivilege()
{
	TOKEN_PRIVILEGES Privileges{};
	Privileges.PrivilegeCount = 1;
	Privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

	HANDLE Token = nullptr;

	if (!LookupPrivilegeValueA(nullptr, "SeDebugPrivilege", &Privileges.Privileges[0].Luid) || !OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &Token))
		return false;

	//
	// This succeeds even when we don't hold the privilege, only the last error says if it really got enabled
	//
	AdjustTokenPrivileges(Token, FALSE, &Privileges, 0, nullptr, nullptr);

	const bool Enabled = GetLastError() == ERROR_SUCCESS;

	CloseHandle(Token);

	return Enabled;
}

void OsiPrintAccess(const char* Name, HANDLE Handle)
{
	if (Handle)
	{
		std::println("  {:<26} granted", Name);
		CloseHandle(Handle);
		return;
	}

	//
	// The anti-tamper check has its own status code, so we can tell it apart from a normal access denied
	//
	std::println("  {:<26} {}", Name, RtlGetLastNtStatus() == STATUS_ANTI_TAMPER_DENIED ? "denied by anti-tamper" : "denied");
}
