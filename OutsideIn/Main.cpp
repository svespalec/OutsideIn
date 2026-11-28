#include "Structs/Native.hpp"
#include "Structs/Rights.hpp"
#include "Utils/Utils.hpp"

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

	//
	// The attribute is the only special part, after that it's a completely normal CreateProcessA
	//
	const bool Created =
		UpdateProcThreadAttribute(
			Attributes, 0, PROC_THREAD_ATTRIBUTE_ANTI_TAMPER, &Policy, sizeof(Policy), nullptr, nullptr) &&
		CreateProcessA(
			Application, CommandLine, Harden ? &Security : nullptr, nullptr, FALSE, EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &Startup.StartupInfo, Process
		);

	const DWORD Error = Created ? ERROR_SUCCESS : GetLastError();

	LocalFree(Security.lpSecurityDescriptor);
	DeleteProcThreadAttributeList(Attributes);

	return Error;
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

bool OsiRun(const std::vector<std::string>& Command, bool Harden)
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
	// Windows wants the child's arguments as one string, so glue them back together and quote the ones with spaces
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
	// Even we get cut down on the handle CreateProcessA hands back, so check that it really happened
	//
	const ACCESS_MASK Access = OsiGrantedAccess(Process.hProcess);

	std::println("[INFO] Started as pid {} with the anti-tamper attribute", Process.dwProcessId);
	std::println("[INFO] Our handle to it has access {:#x}, this is {}", Access, Access == ANTI_TAMPER_CREATOR_ACCESS ? "expected" : "not expected");

	if (Harden)
		std::println("[INFO] Hardened its DACL as well, we don't get SUSPEND_RESUME anymore so a debugger can't attach");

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
	const LSTATUS Status = Enable
		? RegSetKeyValueA(
			  HKEY_LOCAL_MACHINE, Key.c_str(), ANTI_TAMPER_OPTIONS, REG_QWORD, &ANTI_TAMPER_OPTIONS_ENABLE, sizeof(ANTI_TAMPER_OPTIONS_ENABLE))
		: RegDeleteKeyValueA(
			  HKEY_LOCAL_MACHINE, Key.c_str(), ANTI_TAMPER_OPTIONS);

	if (!Enable && Status == ERROR_FILE_NOT_FOUND)
	{
		//
		// It was never on for this image, so lets say that instead of pretending we removed something x)
		//
		std::println("[INFO] AntiTamperOptions isn't set for {}, so there's nothing to turn off", Image);
		return true;
	}

	if (Status != ERROR_SUCCESS)
	{
		std::println("[ERROR] Registry update failed with error {}: {}", Status, std::system_category().message(Status));
		return false;
	}

	std::println("[INFO] AntiTamperOptions {} for {}, applies to processes started from now on", Enable ? "set" : "removed", Image);

	return true;
}

bool OsiAttach(DWORD Pid)
{
	//
	// A debugger attach only needs SUSPEND_RESUME, and the anti-tamper table leaves that one to the owning user and admins
	//
	const HANDLE Process = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, Pid);

	if (!Process && GetLastError() == ERROR_INVALID_PARAMETER)
	{
		std::println("[ERROR] There's no process with pid {}", Pid);
		return false;
	}

	if (!Process && GetLastError() == ERROR_ACCESS_DENIED)
	{
		//
		// This is what a hardened process looks like (run --harden), and without this right there's nothing to attach with
		//
		std::println("[ERROR] Pid {} won't give out SUSPEND_RESUME, so there's no handle to attach with", Pid);
		return false;
	}

	if (!Process)
	{
		const DWORD Error = GetLastError();

		std::println("[ERROR] Couldn't open pid {} with SUSPEND_RESUME, error {}: {}", Pid, Error, std::system_category().message(Error));
		return false;
	}

	//
	// Show the front door is shut first, this is the open that anti-tamper refuses
	//
	std::println("Opening process {} the normal way", Pid);
	OsiPrintAccess("VM_READ", OpenProcess(PROCESS_VM_READ, FALSE, Pid));
	std::println("");

	//
	// DebugActiveProcess would ask for memory rights first and get refused, so make the native call it wraps with our small handle
	//
	NTSTATUS Status = DbgUiConnectToDbg();

	if (NT_SUCCESS(Status))
		Status = NtDebugActiveProcess(Process, DbgUiGetThreadDebugObject());

	if (!NT_SUCCESS(Status))
	{
		std::println("[ERROR] Attaching failed with status {:#x}", static_cast<ULONG>(Status));
		CloseHandle(Process);
		return false;
	}

	//
	// If we die before detaching, the process shouldn't die with us
	//
	DebugSetProcessKillOnExit(FALSE);

	//
	// The first event after an attach is the process being created, and the kernel opens the handles in it for us
	//
	DEBUG_EVENT Event{};

	if (!WaitForDebugEvent(&Event, 5000) || Event.dwDebugEventCode != CREATE_PROCESS_DEBUG_EVENT)
	{
		std::println("[ERROR] Attached, but the create process event never came");
		DbgUiStopDebugging(Process);
		CloseHandle(Process);
		return false;
	}

	const CREATE_PROCESS_DEBUG_INFO& Info = Event.u.CreateProcessInfo;
	const ACCESS_MASK ProcessAccess = OsiGrantedAccess(Info.hProcess);
	const ACCESS_MASK ThreadAccess = OsiGrantedAccess(Info.hThread);

	std::println("[INFO] Attached as a debugger using nothing but a SUSPEND_RESUME handle");
	std::println("");
	std::println("Process handle from the debug event (access {:#x})", ProcessAccess);

	for (const ACCESS_RIGHT& Right : ProcessRights)
		std::println("  {:<26} {}", Right.Name, (ProcessAccess & Right.Mask) == Right.Mask ? "granted" : "not included");

	std::println("");
	std::println("Thread handle from the debug event (access {:#x})", ThreadAccess);

	for (const ACCESS_RIGHT& Right : ThreadRights)
		std::println("  {:<26} {}", Right.Name, (ThreadAccess & Right.Mask) == Right.Mask ? "granted" : "not included");

	std::println("");

	//
	// A mask is just a number, so use the handle for real. Read the image header, then write to a page of our own and read it back
	//
	char Header[2]{};

	if (ReadProcessMemory(Info.hProcess, Info.lpBaseOfImage, Header, sizeof(Header), nullptr))
		std::println("[INFO] Read \"{}\" from the image base at {}", std::string_view(Header, sizeof(Header)), Info.lpBaseOfImage);
	else
		std::println("[ERROR] Reading the image base failed with error {}", GetLastError());

	const char Marker[] = "OutsideIn";
	char Copy[sizeof(Marker)]{};

	const LPVOID Page = VirtualAllocEx(Info.hProcess, nullptr, sizeof(Marker), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

	if (Page && WriteProcessMemory(Info.hProcess, Page, Marker, sizeof(Marker), nullptr) && ReadProcessMemory(Info.hProcess, Page, Copy, sizeof(Copy), nullptr))
		std::println("[INFO] Wrote \"{}\" into a new page at {} and read it back", Copy, Page);
	else
		std::println("[ERROR] Writing into the process failed with error {}", GetLastError());

	if (Page)
		VirtualFreeEx(Info.hProcess, Page, 0, MEM_RELEASE);

	//
	// Let go again, the process carries on like nothing happened
	//
	CloseHandle(Info.hThread);
	CloseHandle(Info.hProcess);

	if (Info.hFile)
		CloseHandle(Info.hFile);

	DbgUiStopDebugging(Process);
	CloseHandle(Process);

	std::println("[INFO] Detached, pid {} keeps running", Pid);

	return true;
}

bool OsiInitialize(int Argc, char** Argv)
{
	//
	// Leave an empty line first so nothing we print is glued to the prompt
	//
	std::println("");

	argparse::ArgumentParser Parser("OutsideIn", "", argparse::default_arguments::help);

	argparse::ArgumentParser Run("run", "", argparse::default_arguments::help);
	Run.add_description("Start a program tamper-protected (no admin needed)");
	Run.add_argument("--harden").help("also take SUSPEND_RESUME out of its DACL, so attach stops working on it").flag();
	Run.add_argument("command").help("the program to start, followed by its arguments").remaining().nargs(argparse::nargs_pattern::at_least_one);

	argparse::ArgumentParser Probe("probe", "", argparse::default_arguments::help);
	Probe.add_description("Show a process's protection and what you may open");
	Probe.add_argument("pid").help("id of the process to look at").scan<'u', DWORD>();

	argparse::ArgumentParser Ifeo("ifeo", "", argparse::default_arguments::help);
	Ifeo.add_description("Protect every launch of an image name (needs admin)");
	Ifeo.add_argument("mode").help("on to protect the image, off to stop").choices("on", "off").metavar("on|off");
	Ifeo.add_argument("image").help("image name, like notepad.exe");

	argparse::ArgumentParser Attach("attach", "", argparse::default_arguments::help);
	Attach.add_description("Get into a protected process anyway by attaching as a debugger");
	Attach.add_argument("pid").help("id of the process to attach to").scan<'u', DWORD>();

	Parser.add_subparser(Run);
	Parser.add_subparser(Probe);
	Parser.add_subparser(Ifeo);
	Parser.add_subparser(Attach);

	try
	{
		Parser.parse_args(Argc, Argv);
	}
	catch (const std::exception& Error)
	{
		std::println("[ERROR] {}", Error.what());
		return false;
	}

	if (!OsiIsFeaturePresent())
	{
		std::println("[ERROR] This Windows build doesn't have OutsideIn, it needs Windows 11 24H2 or newer updated to September 2026 or later");
		return false;
	}

	if (Parser.is_subcommand_used(Ifeo) && !IsUserAnAdmin())
	{
		std::println("[ERROR] ifeo writes under HKLM, so it has to be run from an elevated prompt");
		return false;
	}

	if (Parser.is_subcommand_used(Run))
		return OsiRun(Run.get<std::vector<std::string>>("command"), Run.get<bool>("--harden"));

	if (Parser.is_subcommand_used(Probe))
		return OsiProbe(Probe.get<DWORD>("pid"));

	if (Parser.is_subcommand_used(Ifeo))
		return OsiIfeo(Ifeo.get("mode") == "on", Ifeo.get("image"));

	if (Parser.is_subcommand_used(Attach))
		return OsiAttach(Attach.get<DWORD>("pid"));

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
