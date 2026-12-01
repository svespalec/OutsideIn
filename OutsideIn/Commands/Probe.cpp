#include "Commands.hpp"
#include "../Structs/Native.hpp"
#include "../Structs/Rights.hpp"
#include "../Utils/Utils.hpp"

bool OsiProbe(DWORD Pid)
{
	const HANDLE Token = OsiOpenProcessToken(Pid);

	if (!Token && GetLastError() == ERROR_INVALID_PARAMETER)
	{
		//
		// This is the error OpenProcess gives for a pid that doesn't belong to anything
		//
		std::println("[ERROR] There's no process with pid {}", Pid);
		return false;
	}

	if (!Token)
	{
		//
		// No token means we cant tell if it's protected (SYSTEM or another user's process), but the opens below still say plenty
		//
		std::println("Couldn't read the token of process {}, so there's no telling if it's tamper protected", Pid);
	}
	else
	{
		ULONG Protected = 0;
		DWORD Length = 0;

		GetTokenInformation(Token, TokenIsTamperProtected, &Protected, sizeof(Protected), &Length);

		std::println("Process {} is {}", Pid, Protected ? "tamper protected" : "not tamper protected");

		if (Protected)
		{
			//
			// The app SID is the same for every launch of that file, the instance SID is different each time
			//
			std::println("  App SID       {}", OsiTokenSid(Token, TokenTamperAppSid));
			std::println("  Instance SID  {}", OsiTokenSid(Token, TokenTamperInstanceSid));
		}

		CloseHandle(Token);
	}

	//
	// SeDebugPrivilege normally gets an admin into any process, so turn it on to show it doesn't help here
	//
	const bool Debug = OsiEnableDebugPrivilege();

	std::println("");
	std::println("Opening process {} (elevated: {}, SeDebugPrivilege: {})", Pid, IsUserAnAdmin() ? "yes" : "no", Debug ? "yes" : "no");

	for (const ACCESS_RIGHT& Right : ProcessRights)
		OsiPrintAccess(Right.Name, OpenProcess(Right.Mask, FALSE, Pid));

	if (const DWORD Tid = OsiFirstThread(Pid))
	{
		std::println("");
		std::println("Opening thread {}", Tid);

		for (const ACCESS_RIGHT& Right : ThreadRights)
		{
			OsiPrintAccess(Right.Name, OpenThread(Right.Mask, FALSE, Tid));
		}
	}

	return true;
}
