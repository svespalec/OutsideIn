#include "Commands.hpp"
#include "../Structs/Native.hpp"
#include "../Utils/Utils.hpp"

DWORD OsiCreateProtectedProcess(const char* Application, char* CommandLine, bool Harden, PROCESS_INFORMATION* Process)
{
	//
	// Ask how big a list with one attribute needs to be, then build it
	//
	SIZE_T Size = 0;
	InitializeProcThreadAttributeList(nullptr, 1, 0, &Size);

	std::vector<BYTE> Buffer(Size);
	const auto Attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(Buffer.data());

	if (!InitializeProcThreadAttributeList(Attributes, 1, 0, &Size))
		return GetLastError();

	//
	// The list only keeps a pointer to the policy, so it has to stay alive until CreateProcessA is done
	//
	ANTI_TAMPER_POLICY Policy{};

	STARTUPINFOEXA Startup{};
	Startup.StartupInfo.cb = sizeof(Startup);
	Startup.lpAttributeList = Attributes;

	//
	// Hardening is an ordinary DACL on the new process that leaves SUSPEND_RESUME out for us, so there's no handle to attach a debugger with
	// The owner could normally just write a new DACL, but anti-tamper refuses the WRITE_DAC that takes
	// SYSTEM has to keep everything, the process doesn't even start if csrss can't get at it
	//
	SECURITY_ATTRIBUTES Security{};
	Security.nLength = sizeof(Security);

	const std::string Dacl = std::format("D:P(A;;{:#x};;;{})(A;;GA;;;SY)", ANTI_TAMPER_HARDENED_ACCESS, OsiTokenSid(GetCurrentProcessToken(), TokenUser));

	if (Harden && !ConvertStringSecurityDescriptorToSecurityDescriptorA(Dacl.c_str(), SDDL_REVISION_1, &Security.lpSecurityDescriptor, nullptr))
	{
		const DWORD Error = GetLastError();

		DeleteProcThreadAttributeList(Attributes);
		return Error;
	}

	const LPSECURITY_ATTRIBUTES ProcessSecurity = Harden ? &Security : nullptr;
	const DWORD CreationFlags = EXTENDED_STARTUPINFO_PRESENT;

	//
	// The attribute is the only special part. After that it's a normal CreateProcessA call
	//
	const BOOL Updated = UpdateProcThreadAttribute(
		Attributes, 0, PROC_THREAD_ATTRIBUTE_ANTI_TAMPER,
		&Policy, sizeof(Policy), nullptr, nullptr
	);

	bool Created{};

	if (Updated)
	{
		Created = CreateProcessA(
			Application, CommandLine, ProcessSecurity, nullptr, FALSE,
			CreationFlags, nullptr, nullptr, &Startup.StartupInfo, Process
		);
	}

	const DWORD Error = Created ? ERROR_SUCCESS : GetLastError();

	LocalFree(Security.lpSecurityDescriptor);
	DeleteProcThreadAttributeList(Attributes);

	return Error;
}

bool OsiRun(const std::vector<std::string>& Command, bool Harden, bool Probe)
{
	std::println("[INFO] Looking for {}", Command[0]);

	const std::string Application = OsiFindExecutable(Command[0].c_str());

	if (Application.empty())
	{
		std::println("[ERROR] Couldn't find it as a path, on PATH or in the App Paths registry key");
		return false;
	}

	std::println("[INFO] Found {}", Application);

	//
	// CreateProcessA takes the child's arguments as one string, so join them and quote the ones with spaces
	//
	std::string CommandLine{};

	for (const std::string& Argument : Command)
		CommandLine += Argument.contains(' ') ? std::format("\"{}\" ", Argument) : Argument + " ";

	PROCESS_INFORMATION Process{};

	const DWORD Error = OsiCreateProtectedProcess(Application.c_str(), CommandLine.data(), Harden, &Process);

	if (Error != ERROR_SUCCESS)
	{
		std::println("[ERROR] Launch failed with error {}: {}", Error, std::system_category().message(Error));
		return false;
	}

	//
	// Even the handle CreateProcessA returns to us has reduced access, so check that the reduction happened
	//
	const ACCESS_MASK Access = OsiGrantedAccess(Process.hProcess);

	std::println("[INFO] Started as pid {} with the anti-tamper attribute", Process.dwProcessId);
	std::println("[INFO] Our handle to it has access {:#x}, this is {}", Access, Access == ANTI_TAMPER_CREATOR_ACCESS ? "expected" : "not expected");

	if (Harden)
		std::println("[INFO] Hardened its DACL as well, we don't get SUSPEND_RESUME anymore so a debugger can't attach");

	if (Probe)
	{
		//
		// Now show which access every caller gets on the process, including us
		//
		std::println("");
		OsiProbe(Process.dwProcessId);
	}

	CloseHandle(Process.hThread);
	CloseHandle(Process.hProcess);

	return true;
}
