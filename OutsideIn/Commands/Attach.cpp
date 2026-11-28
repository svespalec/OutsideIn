#include "Commands.hpp"
#include "../Structs/Native.hpp"
#include "../Structs/Rights.hpp"
#include "../Utils/Utils.hpp"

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
