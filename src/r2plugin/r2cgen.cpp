/**
 * @file src/r2plugin/r2cgen.cpp
 * @brief C code generation and token marking.
 * @copyright (c) 2020 Avast Software, licensed under the MIT license.
 */

#include <fstream>
#include <optional>
#include <regex>
#include <rapidjson/istreamwrapper.h>
#include <retdec/llvmir2hll/utils/string.h>

#include "r2plugin/r2data.h"
#include "r2plugin/r2cgen.h"

using namespace retdec::r2plugin;

/**
 * Translation map between decompilation JSON output and r2 understandable
 * annotations.
 */
std::map<const std::string, RSyntaxHighlightType> R2CGenerator::_hig2token = {
	// {"nl", ... }
	// {"ws", ... }
	// {"punc", ... }
	// {"op", ... }
	{"i_gvar", R_SYNTAX_HIGHLIGHT_TYPE_GLOBAL_VARIABLE},
	{"i_lvar", R_SYNTAX_HIGHLIGHT_TYPE_LOCAL_VARIABLE},
	// {"i_mem", R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE},
	{"i_lab", R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD},
	{"i_fnc", R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME},
	{"i_arg", R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_PARAMETER},
	{"keyw" , R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD},
	{"type" , R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE},
	{"preproc" , R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD},
	{"inc", R_SYNTAX_HIGHLIGHT_TYPE_COMMENT},
	{"l_bool", R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE},
	{"l_int", R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE},
	{"l_fp", R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE},
	{"l_str", R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE},
	{"l_sym", R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE},
	{"l_ptr", R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE},
	{"cmnt" , R_SYNTAX_HIGHLIGHT_TYPE_COMMENT}
};

static bool sectionEnabled(RConfig *settings, const char *name)
{
	return !settings || !r_config_node_get(settings, name) || r_config_get_b(settings, name);
}

R2CGenerator::R2CGenerator(const retdec::config::Config &config, RConfig *settings)
	: showHeader(sectionEnabled(settings, "retdec.header"))
	, showPrototypes(sectionEnabled(settings, "retdec.prototypes"))
	, showSections(sectionEnabled(settings, "retdec.sections"))
	, showMetadata(sectionEnabled(settings, "retdec.metadata"))
{
	auto addSymbol = [](auto& symbols, const std::string& name, ut64 address) {
		auto identifier = retdec::llvmir2hll::makeIdentifierValid(name);
		auto [symbol, inserted] = symbols.emplace(identifier, address);
		if (!inserted && symbol->second != address) {
			symbol->second = UT64_MAX;
		}
	};
	for (const auto& function: config.functions) {
		if (function.getStart().isDefined()) {
			addSymbol(functions, function.getName(), function.getStart().getValue());
			if (function.getEnd().isDefined() && !function.parameters.empty()) {
				auto& [end, names] = functionArguments[function.getStart().getValue()];
				end = function.getEnd().getValue();
				for (const auto& argument: function.parameters) {
					names.insert(retdec::llvmir2hll::makeIdentifierValid(argument.getName()));
				}
			}
		}
	}
	for (const auto& global: config.globals) {
		retdec::common::Address address;
		if (global.getStorage().isMemory(address) && address.isDefined()) {
			addSymbol(globals, global.getName(), address.getValue());
		}
	}
}

/**
 * Translaction map interaction method. Usage of this method is preffered to obtain r2 understandable
 * annotation from JSON config token.
 */
std::optional<RSyntaxHighlightType> R2CGenerator::highlightTypeForToken(const std::string &token) const
{
	if (_hig2token.count(token)) {
		return _hig2token.at(token);
	}

	return {};
}

/**
 * Generates annotated code from RetDec's output obrained as JSON.
 *
 * @param root The root of JSON decompilation output.
 */
RCodeMeta* R2CGenerator::provideAnnotations(const rapidjson::Document &root) const
{
	std::string plainCode;
	std::string line;
	std::vector<RCodeMetaItem> annotations;
	std::vector<RCodeMetaItem> lineAnnotations;
	std::optional<ut64> lastAddr;
	std::string section;
	bool atFileHeader = true;
	const bool filterOutput = !showHeader || !showPrototypes || !showSections || !showMetadata;
	static const std::regex heading(R"(^// -{5,} ([^\r\n]+) -{5,}\n?$)");
	auto flushLine = [&]() {
		bool keep = true;
		if (filterOutput) {
			std::smatch match;
			bool sectionHeading = std::regex_match(line, match, heading);
			if (sectionHeading) {
				section = match[1];
			}
			if (sectionHeading || (line != "\n" && line.compare(0, 2, "//"))) {
				atFileHeader = false;
			}
			const bool extraBlank = line == "\n" && (plainCode.empty() ||
				(plainCode.size() >= 2 && plainCode.compare(plainCode.size() - 2, 2, "\n\n") == 0));
			keep = (showHeader || !atFileHeader)
				&& (showSections || !sectionHeading)
				&& (showPrototypes || (section != "Function Prototypes" && section != "Dynamically Linked Functions Without Header"))
				&& (showMetadata || section != "Meta-Information")
				&& !extraBlank;
		}
		if (keep) {
			for (auto item: lineAnnotations) {
				item.start += plainCode.size();
				item.end += plainCode.size();
				annotations.push_back(item);
			}
			plainCode += line;
		}
		line.clear();
		lineAnnotations.clear();
	};

	if (!root.IsObject() || !root.HasMember("tokens") || !root["tokens"].IsArray()) {
		throw DecompilationError("malformed JSON");
	}

	auto tokens = root["tokens"].GetArray();
	for (auto& token: tokens) {
		if (!token.IsObject()) {
			throw DecompilationError("malformed RetDec JSON token");
		}
		if (token.HasMember("addr") && token["addr"].IsString()) {
			std::string addrRaw = token["addr"].GetString();
			if (addrRaw == "") {
				lastAddr.reset();
			}
			else {
				try {
					lastAddr = std::stoull(addrRaw, nullptr, 16);
				} catch (std::exception &e) {
					throw DecompilationError("invalid address: "+addrRaw);
				}
			}
			continue;
		}
		else if (token.HasMember("val") && token["val"].IsString()
				&& token.HasMember("kind") && token["kind"].IsString()) {
			const auto& value = token["val"];
			const std::string kind = token["kind"].GetString();
			size_t bpos = line.size();
			line.append(value.GetString(), value.GetStringLength());
			size_t epos = line.size();

			if (lastAddr.has_value()) {
				RCodeMetaItem item{};
				item.type = R_CODEMETA_TYPE_OFFSET;
				item.offset.offset = *lastAddr;
				item.start = bpos;
				item.end = epos;
				lineAnnotations.push_back(item);
			}

			auto highlight = highlightTypeForToken(kind);
			if (highlight) {
				RCodeMetaItem item{};
				item.type = R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT;
				item.syntax_highlight.type = *highlight;
				item.start = bpos;
				item.end = epos;
				lineAnnotations.push_back(item);
			}

			RCodeMetaItem item{};
			item.start = bpos;
			item.end = epos;
			// r_codemeta_add_item copies names from the JSON document.
			char *name = const_cast<char*>(value.GetString());
			if (kind == "i_arg" || kind == "i_lvar") {
				bool isParameter = kind == "i_arg";
				if (!isParameter && lastAddr) {
					auto function = functionArguments.upper_bound(*lastAddr);
					if (function != functionArguments.begin()) {
						const auto& [end, names] = (--function)->second;
						isParameter = *lastAddr < end && names.count(name);
					}
				}
				item.type = isParameter ? R_CODEMETA_TYPE_FUNCTION_PARAMETER : R_CODEMETA_TYPE_LOCAL_VARIABLE;
				item.variable.name = name;
				lineAnnotations.push_back(item);
			} else if (kind == "i_fnc" || kind == "i_gvar") {
				const auto& symbols = kind == "i_fnc" ? functions : globals;
				auto symbol = symbols.find(name);
				if (symbol != symbols.end() && symbol->second != UT64_MAX) {
					item.type = kind == "i_fnc" ? R_CODEMETA_TYPE_FUNCTION_NAME : R_CODEMETA_TYPE_GLOBAL_VARIABLE;
					item.reference.name = name;
					item.reference.offset = symbol->second;
					lineAnnotations.push_back(item);
				}
			} else if (kind == "l_str" && token.HasMember("ref") && token["ref"].IsUint64()) {
				item.type = R_CODEMETA_TYPE_CONSTANT_VARIABLE;
				item.reference.offset = token["ref"].GetUint64();
				lineAnnotations.push_back(item);
			}
			if (kind == "nl") {
				flushLine();
			}
		}
		else {
			throw DecompilationError("malformed RetDec JSON output");
		}
	}

	flushLine();
	auto code = r_codemeta_new(plainCode.c_str());
	if (!code) {
		throw DecompilationError("unable to allocate memory");
	}
	for (auto& annotation: annotations) {
		r_codemeta_add_item(code, &annotation);
	}

	return code;
}

/**
 * Generates output by parsing RetDec's JSON output and calling R2CGenerator::provideAnnotations.
 */
RCodeMeta* R2CGenerator::generateOutput(const std::string &rdoutJson) const
{
	std::ifstream jsonFile(rdoutJson, std::ios::in | std::ios::binary);
	if (!jsonFile) {
		throw DecompilationError("unable to open RetDec output: "+rdoutJson);
	}

	rapidjson::IStreamWrapper input(jsonFile);
	rapidjson::Document root;
	if (root.ParseStream(input).HasParseError()) {
		throw DecompilationError("unable to parse RetDec JSON output");
	}

	return provideAnnotations(root);
}
