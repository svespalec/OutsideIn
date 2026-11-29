#pragma once

//
// FYI, SDKs older than September 2026 have none of this, and the newer ones only have part of it under their own names
// The values come from ntoskrnl and KernelBase 10.0.26100.9974
//

//
// Attribute number 36 with PROC_THREAD_ATTRIBUTE_INPUT set, this is what carries the policy into CreateProcess
// The public symbols call number 36 PsAttributeIsolationConfiguration, the SDK has it as PROC_THREAD_ATTRIBUTE_ISOLATION_CONFIGURATION
//
constexpr DWORD_PTR PROC_THREAD_ATTRIBUTE_ANTI_TAMPER = 0x20024;

//
// The SDK has this as SECURITY_ISOLATION_CONFIGURATION, the names here are mine
// The fields are named after where the kernel puts them in _SE_ANTITAMPER_POLICY (that one is in the public symbols)
// DebugPolicy    bit 0 AllowDebugging
// UiPolicy       bit 0 BlockUiAccess, then AllowExternalHook, AllowHandleAccess, AllowWindowMessages, AllowSyntheticInput
// ProcessPolicy  bit 0 NeverInheritFromParent, then AllowInheritFromAnyIdentity, ShareInstanceWithChildren
// SigningPolicy  bit 0 RequireSigning, bit 1 RequireSignedLibraries, and SigningLevel is the level they have to meet
//
struct ANTI_TAMPER_POLICY
{
	ULONG Size = 28;
	ULONG Enable = 1;
	ULONG DebugPolicy = 0;
	ULONG UiPolicy = 0;
	ULONG ProcessPolicy = 0;
	ULONG SigningPolicy = 0;
	ULONG SigningLevel = 0;
};

static_assert(sizeof(ANTI_TAMPER_POLICY) == 28);

//
// REG_QWORD under an image's IFEO key that the kernel reads at process creation
// It's twelve two-bit fields, one for each policy bit, and protection turns on when the lowest field is 1
//
constexpr char ANTI_TAMPER_OPTIONS[] = "AntiTamperOptions";
constexpr ULONGLONG ANTI_TAMPER_OPTIONS_ENABLE = 1;

//
// Token information classes that came with the feature, they say if a process is protected and who it is
// Windows builds without the feature reject them, which makes for an easy way to check if it's there
// The SDK and phnt have the same four as TokenHasTamperProtection, TokenAppIdentitySid, TokenAppInstanceSid and TokenAppSuiteSid
//
constexpr auto TokenIsTamperProtected = static_cast<TOKEN_INFORMATION_CLASS>(53);
constexpr auto TokenTamperAppSid = static_cast<TOKEN_INFORMATION_CLASS>(54);
constexpr auto TokenTamperInstanceSid = static_cast<TOKEN_INFORMATION_CLASS>(55);
constexpr auto TokenTamperSuiteSid = static_cast<TOKEN_INFORMATION_CLASS>(56);

//
// What a handle open fails with when the anti-tamper check is what refused it, instead of the usual STATUS_ACCESS_DENIED
//
constexpr auto STATUS_ANTI_TAMPER_DENIED = static_cast<NTSTATUS>(0xC00001C0);

//
// All a protected process's creator is left with on the handle it gets back, which is terminate, suspend and query
//
constexpr ACCESS_MASK ANTI_TAMPER_CREATOR_ACCESS = 0x101C01;

//
// What a hardened process leaves its own user, which is query, terminate and wait
// SUSPEND_RESUME is what a debugger attach needs, and anti-tamper refuses the WRITE_DAC it would take to hand it back out
//
constexpr ACCESS_MASK ANTI_TAMPER_HARDENED_ACCESS = 0x101401;

//
// The NTSTATUS behind the last failed Win32 call, it's exported by ntdll but no SDK header declares it
//
EXTERN_C NTSYSAPI NTSTATUS NTAPI RtlGetLastNtStatus();

//
// What DebugActiveProcess runs on underneath, also exported by ntdll without a header
// We call these ourselves because DebugActiveProcess opens the process for memory access first, and that open gets refused
//
EXTERN_C NTSYSAPI NTSTATUS NTAPI DbgUiConnectToDbg();
EXTERN_C NTSYSAPI HANDLE NTAPI DbgUiGetThreadDebugObject();
EXTERN_C NTSYSAPI NTSTATUS NTAPI DbgUiStopDebugging(HANDLE Process);
EXTERN_C NTSYSAPI NTSTATUS NTAPI NtDebugActiveProcess(HANDLE Process, HANDLE DebugObject);
