/**
 * @file src/r2plugin/console/decompiler.cpp
 * @brief implementation of decompiler console (pdz_).
 * @copyright (c) 2020 avast software, licensed under the mit license.
 */

#include "r2plugin/console/decompiler.h"
#include "r2plugin/console/data_analysis.h"

namespace retdec {
namespace r2plugin {

DecompilerConsole::DecompilerConsole(): Console(
	"pdz",
	"Native RetDec decompiler plugin.",
	{
		{"", DecompileCurrent},
		{"*", DecompileCommentCurrent},
		{"a", DecompilerDataAnalysis},
		{"e", ShowUsedEnvironment},
		{"j", DecompileJsonCurrent},
		{"o", DecompileWithOffsetsCurrent}
	})
{
}

const Console::Command DecompilerConsole::DecompileCurrent = {
	"Show decompilation result of current function.",
	DecompilerConsole::decompileCurrent
};

const Console::Command DecompilerConsole::DecompileWithOffsetsCurrent = {
	"Show current decompiled function side by side with offsets.",
	DecompilerConsole::decompileWithOffsetsCurrent
};

const Console::Command DecompilerConsole::DecompileJsonCurrent = {
	"Dump current decompiled function as JSON.",
	DecompilerConsole::decompileJsonCurrent
};

const Console::Command DecompilerConsole::DecompileCommentCurrent = {
	"Return decompilation of current function to r2 as comment.",
	DecompilerConsole::decompileCommentCurrent
};

const Console::Command DecompilerConsole::DecompilerDataAnalysis = {
	"Run RetDec analysis.",
	DataAnalysisConsole::handleCommand,
	true
};

const Console::Command DecompilerConsole::ShowUsedEnvironment = {
	"Show environment variables.",
	DecompilerConsole::showEnvironment
};

DecompilerConsole DecompilerConsole::console;

config::Config DecompilerConsole::createConsoleConfig(const R2Database& binInfo)
{
	auto fnc = binInfo.fetchSeekedFunction();
	auto config = createConfig(binInfo, cacheName(fnc));
	config.parameters.selectedRanges.insert(fnc);
	config.parameters.setIsSelectedDecodeOnly(true);

	binInfo.fetchFunctionsAndGlobals(config);

	return config;
}

bool DecompilerConsole::handleCommand(const std::string& command, const R2Database& info)
{
	return DecompilerConsole::console.handle(command, info);
}

bool DecompilerConsole::decompileCurrent(const std::string&, const R2Database& binInfo)
{
	auto config = createConsoleConfig(binInfo);
	auto code = decompile(config, true, binInfo.core().config);
	if (!code)
		return false;

	std::unique_ptr<char, decltype(&free)> output(
		r_codemeta_print2(code.get(), nullptr, binInfo.core().anal), free);
	if (output)
		r_cons_print(binInfo.core().cons, output.get());
	return bool(output);
}

bool DecompilerConsole::decompileWithOffsetsCurrent(const std::string&, const R2Database& binInfo)
{
	auto config = createConsoleConfig(binInfo);

	auto code = decompile(config, true, binInfo.core().config);
	if (!code)
		return false;

	std::unique_ptr<RVecCodeMetaOffset, decltype(&RVecCodeMetaOffset_free)> offsets(
		r_codemeta_line_offsets(code.get()), RVecCodeMetaOffset_free);
	std::unique_ptr<char, decltype(&free)> output(
		r_codemeta_print2(code.get(), offsets.get(), binInfo.core().anal), free);
	if (output)
		r_cons_print(binInfo.core().cons, output.get());
	return bool(output);
}

bool DecompilerConsole::decompileJsonCurrent(const std::string&, const R2Database& binInfo)
{
	auto config = createConsoleConfig(binInfo);

	auto code = decompile(config, true, binInfo.core().config);
	if (!code)
		return false;

	std::unique_ptr<char, decltype(&free)> output(r_codemeta_print_json(code.get()), free);
	if (output)
		r_cons_println(binInfo.core().cons, output.get());
	return bool(output);
}

bool DecompilerConsole::decompileCommentCurrent(const std::string&, const R2Database& binInfo)
{
	auto config = createConsoleConfig(binInfo);

	auto code = decompile(config, true, binInfo.core().config);
	if (!code)
		return false;

	std::unique_ptr<char, decltype(&free)> output(r_codemeta_print_comment_cmds(code.get()), free);
	if (output)
		r_cons_print(binInfo.core().cons, output.get());
	return bool(output);
}

bool DecompilerConsole::showEnvironment(const std::string&, const R2Database& binInfo)
{
	std::string outDir;
	try {
		outDir = getOutDirPath("").string();
	} catch(const DecompilationError &e) {
		outDir = e.what();
	}

	r_cons_printf(binInfo.core().cons, "DEC_SAVE_DIR = %s\n", outDir.c_str());
	return true;
}

}
}
