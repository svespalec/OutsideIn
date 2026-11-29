#include "Commands/Commands.hpp"
#include "Utils/Utils.hpp"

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
	Run.add_argument("--no-probe").help("don't probe it afterwards, just start it").flag();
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
		return OsiRun(Run.get<std::vector<std::string>>("command"), Run.get<bool>("--harden"), !Run.get<bool>("--no-probe"));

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
