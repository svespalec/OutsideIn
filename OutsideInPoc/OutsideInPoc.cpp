#include <cstdlib>
#include <print>
#include <string_view>
#include <Windows.h>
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

bool OsiUsage()
{
	std::println("OutsideIn run <program> [arguments...]   start a program tamper-protected (no admin needed)");
	std::println("OutsideIn probe <pid>                    show a process's protection and what you may open");
	std::println("OutsideIn ifeo on|off <image.exe>        protect every launch of an image name (needs admin)");

	return false;
}

bool OsiRun(int Argc, char** Argv)
{
	const std::string_view Program = Argv[2];

	//
	// TODO: launch it with the anti-tamper attribute and pass the rest of the args through
	//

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
		return OsiRun(Argc, Argv);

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
