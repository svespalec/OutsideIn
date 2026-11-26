#pragma once

#include <Windows.h>

//
// None of this is in the SDK, the values come from ntoskrnl and KernelBase 10.0.26100.9974
//

//
// Attribute number 36 with PROC_THREAD_ATTRIBUTE_INPUT set, this is what carries the policy into CreateProcess
//
constexpr DWORD_PTR PROC_THREAD_ATTRIBUTE_ANTI_TAMPER = 0x20024;

//
// Struct and field names are my own guesses rebuilt from the kernel validation code
// Enable is the only field I've figured out, so everything else stays zero
//
struct ANTI_TAMPER_POLICY
{
	ULONG Size = 28;
	ULONG Enable = 1;
	ULONG Relaxation = 0;
	ULONG UiPolicy = 0;
	ULONG InstancePolicy = 0;
	ULONG Unknown = 0;
	ULONG Level = 0;
};

static_assert(sizeof(ANTI_TAMPER_POLICY) == 28);
