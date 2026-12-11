/**
 * @file src/r2plugin/console/data_analysis.cpp
 * @brief Implementation of data analysis console (pdza_).
 * @copyright (c) 2020 Avast Software, licensed under the MIT license.
 */

#include <algorithm>
#include <regex>

#include "r2plugin/r2retdec.h"
#include "r2plugin/console/data_analysis.h"

namespace retdec {
namespace r2plugin {

Console::Command DataAnalysisConsole::AnalyzeRange{
	"Analyze and import functions at specified range. "
	"Defaults to the range of the current function.",
	analyzeRange,
	false,
	"[start-end]"
};

Console::Command DataAnalysisConsole::AnalyzeWholeBinary{
	"Analyze and import all functions.",
	analyzeWholeBinary
};

DataAnalysisConsole DataAnalysisConsole::console;

DataAnalysisConsole::DataAnalysisConsole(): Console(
	"pdza",
	"Run RetDec analysis.",
	{
		{"", AnalyzeRange},
		{"a", AnalyzeWholeBinary},
		{"b", {"Import basic blocks for functions in the binary.", [](const std::string&, const R2Database& info) {
			importControlFlow(info);
			return true;
		}}}
	})
{
}

bool DataAnalysisConsole::handleCommand(const std::string& command, const R2Database& info)
{
	return DataAnalysisConsole::console.handle(command, info);
}

common::AddressRange DataAnalysisConsole::parseRange(const std::string& range)
{
	std::smatch match;
	static const std::regex rangeRegex(R"(\s*(0[xX][0-9a-fA-F]+|[0-9]+)(?:\s*-\s*|\s+)(0[xX][0-9a-fA-F]+|[0-9]+)\s*)");

	if (!std::regex_match(range, match, rangeRegex))
		throw DecompilationError("Invalid range: "+range);

	auto parseAddress = [](const std::string& value) {
		return std::stoull(value, nullptr, value.find_first_of("xX") == 1 ? 16 : 10);
	};
	auto beginRange = parseAddress(match[1].str());
	auto endRange = parseAddress(match[2].str());
	if (endRange <= beginRange)
		throw DecompilationError("range end must be greater than its start");

	return common::AddressRange(beginRange, endRange);
}

common::AddressRange defaultAnalysisRange(const common::Address& start)
{
	// Magic constant 2000 should be more cleverly set.
	return {start, start+2000};
}

/**
 * Runs decompilation on range of currently seeked function. Optional argument is
 */
bool DataAnalysisConsole::analyzeRange(const std::string& command, const R2Database& binInfo)
{
	common::AddressRange toAnalyze;
	auto space = std::find(command.begin(), command.end(), ' ');
	if (space != command.end()) {
		toAnalyze = parseRange(std::string(std::next(space), command.end()));
	}
	else {
		try {
			auto fnc = binInfo.fetchSeekedFunction();
			toAnalyze = fnc;
			if (fnc.getSize() == 0)
				toAnalyze = defaultAnalysisRange(fnc.getStart());
		} catch (DecompilationError){
			toAnalyze = defaultAnalysisRange(binInfo.seekedAddress());
		}
	}

	auto config = createConfig(binInfo, "analysis-range");

	// TODO:
	// RetDec experiences off by one error.
	// This should be noted in RetDec issue.
	if (toAnalyze.getStart() != 0)
		toAnalyze.setStart(toAnalyze.getStart()-1);

	config.parameters.selectedRanges.insert(toAnalyze);
	config.parameters.setIsSelectedDecodeOnly(true);

	if (!decompile(config, false))
		return false;

	binInfo.setFunctions(config);

	return true;
}

bool DataAnalysisConsole::analyzeWholeBinary(const std::string&, const R2Database& binInfo)
{
	auto config = createConfig(binInfo, "whole");

	if (!decompile(config, false))
		return false;

	binInfo.setFunctions(config);

	return true;
}

}
}
