#include <cstdlib>
#include <print>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>
#include <Windows.h>
#include "AntiTamper.hpp"
#include "Utils/Utils.hpp"

bool OsiUsage()
{
	std::println("OutsideIn run <program> [arguments...]   start a program tamper-protected (no admin needed)");
	std::println("OutsideIn probe <pid>                    show a process's protection and what you may open");
	std::println("OutsideIn ifeo on|off <image.exe>        protect every launch of an image name (needs admin)");

	return false;
}

DWORD OsiCreateProtectedProcess(const char* Application, char* CommandLine, PROCESS_INFORMATION* Process)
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
	// The attribute is the only special part, after that it's a completely normal CreateProcessA
	//
	const bool Created =
		UpdateProcThreadAttribute(
			Attributes, 0, PROC_THREAD_ATTRIBUTE_ANTI_TAMPER, &Policy, sizeof(Policy), nullptr, nullptr) &&
		CreateProcessA(
			Application, CommandLine, nullptr, nullptr, FALSE, EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &Startup.StartupInfo, Process
		);

	const DWORD Error = Created ? ERROR_SUCCESS : GetLastError();

	DeleteProcThreadAttributeList(Attributes);

	return Error;
}

bool OsiRun(char** Argv)
{
	const std::string Application = OsiFindExecutable(Argv[2]);

	if (Application.empty())
	{
		std::println("Couldn't find '{}'", Argv[2]);
		return false;
	}

	//
	// Everything after "run" on our own command line is the child's command line, quotes and all
	//
	PROCESS_INFORMATION Process{};
	const DWORD Error = OsiCreateProtectedProcess(Application.c_str(), OsiSkipArguments(GetCommandLineA(), 2), &Process);

	if (Error != ERROR_SUCCESS)
	{
		std::println("Launch failed with error {}: {}", Error, std::system_category().message(Error));
		return false;
	}

	std::println("Started {} as pid {}", Application, Process.dwProcessId);
	std::println("Access on the handle CreateProcessA gave back: {:#x}", OsiGrantedAccess(Process.hProcess));

	CloseHandle(Process.hThread);
	CloseHandle(Process.hProcess);

	return true;
}

bool OsiProbe(char** Argv)
{
	char* End = nullptr;
	const DWORD Pid = strtoul(Argv[2], &End, 10);

	if (Pid == 0 || *End != '\0')
		return OsiUsage();

	//
	// TODO: show if it's protected and which access rights we can still open it with
	//

	return true;
}

bool OsiIfeo(char** Argv)
{
	const std::string_view Mode = Argv[2];

	if (Mode != "on" && Mode != "off")
		return OsiUsage();

	const bool Enable = Mode == "on";

	std::string_view Image = Argv[3];

	if (const size_t Slash = Image.find_last_of("\\/"); Slash != std::string_view::npos)
	{
		//
		// IFEO only matches on the file name, so strip the folder if we got a full path
		//
		Image.remove_prefix(Slash + 1);
	}

	//
	// TODO: set AntiTamperOptions under the image's IFEO key, or delete it when turning it off
	//

	return true;
}

bool OsiInitialize(int Argc, char** Argv)
{
	const std::string_view Command = Argc > 1 ? Argv[1] : "";

	if (Command == "run" && Argc >= 3)
		return OsiRun(Argv);

	if (Command == "probe" && Argc == 3)
		return OsiProbe(Argv);

	if (Command == "ifeo" && Argc == 4)
		return OsiIfeo(Argv);

	return OsiUsage();
}

int main(int Argc, char** Argv)
{
	return OsiInitialize(Argc, Argv) ? EXIT_SUCCESS : EXIT_FAILURE;
}
