#include <cstdlib>
#include <exception>
#include <format>
#include <print>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>
#include <Windows.h>
#include <ShlObj.h>
#include <argparse/argparse.hpp>
#include "AntiTamper.hpp"
#include "Utils/Utils.hpp"

bool OsiIsFeaturePresent()
{
	ULONG Protected = 0;
	DWORD Length = 0;

	//
	// Builds without the feature don't know this token class, so asking about our own token is enough to tell
	//
	return GetTokenInformation(GetCurrentProcessToken(), TokenIsTamperProtected, &Protected, sizeof(Protected), &Length);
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

struct ACCESS_RIGHT
{
	ACCESS_MASK Mask;
	const char* Name;
};

constexpr ACCESS_RIGHT ProcessRights[] =
{
	{ PROCESS_QUERY_LIMITED_INFORMATION, "QUERY_LIMITED_INFORMATION" },
	{ PROCESS_QUERY_INFORMATION, "QUERY_INFORMATION" },
	{ PROCESS_TERMINATE, "TERMINATE" },
	{ PROCESS_SUSPEND_RESUME, "SUSPEND_RESUME" },
	{ PROCESS_VM_READ, "VM_READ" },
	{ PROCESS_VM_WRITE, "VM_WRITE" },
	{ PROCESS_VM_OPERATION, "VM_OPERATION" },
	{ PROCESS_CREATE_THREAD, "CREATE_THREAD" },
	{ PROCESS_DUP_HANDLE, "DUP_HANDLE" },
	{ PROCESS_SET_INFORMATION, "SET_INFORMATION" },
	{ WRITE_DAC, "WRITE_DAC" }
};

constexpr ACCESS_RIGHT ThreadRights[] =
{
	{ THREAD_QUERY_LIMITED_INFORMATION, "QUERY_LIMITED_INFORMATION" },
	{ THREAD_QUERY_INFORMATION, "QUERY_INFORMATION" },
	{ THREAD_TERMINATE, "TERMINATE" },
	{ THREAD_SUSPEND_RESUME, "SUSPEND_RESUME" },
	{ THREAD_GET_CONTEXT, "GET_CONTEXT" },
	{ THREAD_SET_CONTEXT, "SET_CONTEXT" },
	{ THREAD_SET_INFORMATION, "SET_INFORMATION" },
	{ THREAD_IMPERSONATE, "IMPERSONATE" }
};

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

bool OsiProbe(DWORD Pid)
{
	const HANDLE Token = OsiOpenProcessToken(Pid);

	if (!Token)
	{
		std::println("Couldn't open the token of process {}", Pid);
		return false;
	}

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
		std::println("  Suite SID     {}", OsiTokenSid(Token, TokenTamperSuiteSid));
	}

	CloseHandle(Token);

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
			OsiPrintAccess(Right.Name, OpenThread(Right.Mask, FALSE, Tid));
	}

	return true;
}

bool OsiRun(const std::vector<std::string>& Command)
{
	const std::string Application = OsiFindExecutable(Command[0].c_str());

	if (Application.empty())
	{
		std::println("Couldn't find '{}'", Command[0]);
		return false;
	}

	//
	// Windows wants the child's arguments as one string, so glue them back together and quote the ones with spaces
	//
	std::string CommandLine;

	for (const std::string& Argument : Command)
		CommandLine += Argument.contains(' ') ? std::format("\"{}\" ", Argument) : Argument + " ";

	PROCESS_INFORMATION Process{};
	const DWORD Error = OsiCreateProtectedProcess(Application.c_str(), CommandLine.data(), &Process);

	if (Error != ERROR_SUCCESS)
	{
		std::println("Launch failed with error {}: {}", Error, std::system_category().message(Error));
		return false;
	}

	std::println("Started {} as pid {}", Application, Process.dwProcessId);
	std::println("Access on the handle CreateProcessA gave back: {:#x}", OsiGrantedAccess(Process.hProcess));
	std::println("");

	//
	// Now show what everyone else gets to do with it, us included
	//
	OsiProbe(Process.dwProcessId);

	CloseHandle(Process.hThread);
	CloseHandle(Process.hProcess);

	return true;
}

bool OsiIfeo(bool Enable, std::string_view Image)
{
	if (const size_t Slash = Image.find_last_of("\\/"); Slash != std::string_view::npos)
	{
		//
		// IFEO only matches on the file name, so strip the folder if we got a full path
		//
		Image.remove_prefix(Slash + 1);
	}

	const std::string Key = std::format("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{}", Image);

	//
	// Turning it off only deletes our value, the key might hold other options for that image
	//
	LSTATUS Status = Enable
		? RegSetKeyValueA(
			  HKEY_LOCAL_MACHINE, Key.c_str(), ANTI_TAMPER_OPTIONS, REG_QWORD, &ANTI_TAMPER_OPTIONS_ENABLE, sizeof(ANTI_TAMPER_OPTIONS_ENABLE))
		: RegDeleteKeyValueA(
			  HKEY_LOCAL_MACHINE, Key.c_str(), ANTI_TAMPER_OPTIONS);

	if (!Enable && Status == ERROR_FILE_NOT_FOUND)
	{
		//
		// It was never on for this image, so there's nothing to remove
		//
		Status = ERROR_SUCCESS;
	}

	if (Status != ERROR_SUCCESS)
	{
		std::println("Registry update failed with error {}: {}", Status, std::system_category().message(Status));
		return false;
	}

	std::println("AntiTamperOptions {} for {}, applies to processes started from now on", Enable ? "set" : "removed", Image);

	return true;
}

bool OsiInitialize(int Argc, char** Argv)
{
	argparse::ArgumentParser Parser("OutsideIn", "", argparse::default_arguments::help);

	argparse::ArgumentParser Run("run", "", argparse::default_arguments::help);
	Run.add_description("Start a program tamper-protected (no admin needed)");
	Run.add_argument("command").help("the program to start, followed by its arguments").remaining().nargs(argparse::nargs_pattern::at_least_one);

	argparse::ArgumentParser Probe("probe", "", argparse::default_arguments::help);
	Probe.add_description("Show a process's protection and what you may open");
	Probe.add_argument("pid").help("id of the process to look at").scan<'u', DWORD>();

	argparse::ArgumentParser Ifeo("ifeo", "", argparse::default_arguments::help);
	Ifeo.add_description("Protect every launch of an image name (needs admin)");
	Ifeo.add_argument("mode").help("on to protect the image, off to stop").choices("on", "off").metavar("on|off");
	Ifeo.add_argument("image").help("image name, like notepad.exe");

	Parser.add_subparser(Run);
	Parser.add_subparser(Probe);
	Parser.add_subparser(Ifeo);

	try
	{
		Parser.parse_args(Argc, Argv);
	}
	catch (const std::exception& Error)
	{
		std::println("{}", Error.what());
		return false;
	}

	if (!OsiIsFeaturePresent())
	{
		std::println("This Windows build doesn't have OutsideIn, it needs Windows 11 24H2 or newer updated to September 2026 or later");
		return false;
	}

	if (Parser.is_subcommand_used(Ifeo) && !IsUserAnAdmin())
	{
		std::println("ifeo writes under HKLM, so it has to be run from an elevated prompt");
		return false;
	}

	if (Parser.is_subcommand_used(Run))
		return OsiRun(Run.get<std::vector<std::string>>("command"));

	if (Parser.is_subcommand_used(Probe))
		return OsiProbe(Probe.get<DWORD>("pid"));

	if (Parser.is_subcommand_used(Ifeo))
		return OsiIfeo(Ifeo.get("mode") == "on", Ifeo.get("image"));

	//
	// No command given, so show what is available
	//
	std::print("{}", Parser.help().str());

	return false;
}

int main(int Argc, char** Argv)
{
	return OsiInitialize(Argc, Argv) ? EXIT_SUCCESS : EXIT_FAILURE;
}
