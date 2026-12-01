#include "Commands.hpp"
#include "../Structs/Native.hpp"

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

	LSTATUS Status{};

	if (Enable)
	{
		Status = RegSetKeyValueA(
			HKEY_LOCAL_MACHINE,
			Key.c_str(),
			ANTI_TAMPER_OPTIONS,
			REG_QWORD,
			&ANTI_TAMPER_OPTIONS_ENABLE,
			sizeof(ANTI_TAMPER_OPTIONS_ENABLE)
		);
	}
	else
	{
		//
		// Turning it off only deletes our value, because the key might hold other options for that image
		//
		Status = RegDeleteKeyValueA(HKEY_LOCAL_MACHINE, Key.c_str(), ANTI_TAMPER_OPTIONS);
	}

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
