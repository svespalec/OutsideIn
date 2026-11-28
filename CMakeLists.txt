cmake_minimum_required(VERSION 3.25)
project(OutsideIn LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)
FetchContent_Declare(argparse GIT_REPOSITORY https://github.com/p-ranav/argparse GIT_TAG v3.2)
FetchContent_MakeAvailable(argparse)

add_executable(OutsideIn
  OutsideIn/Main.cpp
  OutsideIn/Commands/Attach.cpp
  OutsideIn/Commands/Ifeo.cpp
  OutsideIn/Commands/Probe.cpp
  OutsideIn/Commands/Run.cpp
  OutsideIn/Utils/Utils.cpp
)

target_compile_definitions(OutsideIn PRIVATE NOMINMAX)
target_precompile_headers(OutsideIn PRIVATE OutsideIn/Pch/Pch.hpp)
target_link_libraries(OutsideIn PRIVATE argparse::argparse)
