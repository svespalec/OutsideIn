#pragma once

//
// Everything that isn't ours gets included here once, CMake precompiles it and puts it in front of every source file. Just to keep things neat :)
//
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
#include <sddl.h>
#include <TlHelp32.h>
#include <winternl.h>

#include <argparse/argparse.hpp>
