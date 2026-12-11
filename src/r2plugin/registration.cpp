/**
 * @file src/r2plugin/registration.cpp
 * @brief Module that implements registration logic to r2 console.
 * @copyright (c) 2020 Avast Software, licensed under the MIT license.
 */

#include <cstring>
#include <mutex>

#include <retdec/utils/io/log.h>
#include <r_core.h>

#include "r2plugin/r2data.h"
#include "r2plugin/console/decompiler.h"

using namespace retdec::r2plugin;
using namespace retdec::utils::io;

static bool r2retdec_init(RCorePluginSession *session)
{
	auto config = session->core->config;
	const bool locked = config->lock;
	r_config_lock(config, false);
	r_config_node_desc(r_config_set_b(config, "retdec.header", true), "Show the RetDec file header");
	r_config_node_desc(r_config_set_b(config, "retdec.prototypes", true), "Show function prototypes in RetDec output");
	r_config_node_desc(r_config_set_b(config, "retdec.sections", true), "Show section headings in RetDec output");
	r_config_node_desc(r_config_set_b(config, "retdec.metadata", true), "Show metadata at the end of RetDec output");
	r_config_lock(config, locked);
	return true;
}

/**
 * R2 console registration method. This method is called
 * after each command typed into r2. If the function wants
 * to respond on provided command, provides response and returns true.
 * Activation method for this function is matching prefix of the input.
 *  -> prefix(input) == CMD_PREFIX
 *
 * Otherwise the function must return false which will indicate that
 * other command should be executed.
 */
static bool r2retdec_cmd(RCorePluginSession *session, const char *input)
{
	static std::mutex mutex;
	if (std::strncmp(input, "pdz", 3)) {
		return false;
	}
	R2Database binInfo(*session->core);

	try {
		std::lock_guard<std::mutex> lock (mutex);
		return DecompilerConsole::handleCommand(std::string(input), binInfo);
	}
	catch (const std::exception& e) {
		Log::error() << Log::Error << e.what() << std::endl;
		return true;
	}
}

// Structure containing plugin info.
static char pluginName[] = "r2retdec";
static char pluginDescription[] = "RetDec integration";
static char pluginAuthor[] = "Avast";
static char pluginVersion[] = R2RETDEC_VERSION;
static char pluginLicense[] = "MIT";

static RCorePlugin r_core_plugin_retdec = {
	{pluginName, pluginDescription, pluginAuthor, pluginVersion, pluginLicense,
	 nullptr, nullptr, R_PLUGIN_STATUS_GOOD},
	r2retdec_init,
	nullptr,
	r2retdec_cmd,
	nullptr,
	nullptr
};

#ifndef CORELIB
extern "C" {
R_API RLibStruct radare_plugin = {
	/* .type = */ R_LIB_TYPE_CORE,
	/* .data = */ &r_core_plugin_retdec,
	/* .version = */ R2_VERSION,
	/* .free = */ nullptr,
	/* .pkgname = */ "r2retdec",
	/* .abiversion = */ R2_ABIVERSION
};
}
#endif
