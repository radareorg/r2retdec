/**
 * @file src/r2plugin/r2cgen.cpp
 * @brief C code generation and token marking.
 * @copyright (c) 2020 Avast Software, licensed under the MIT license.
 */

#include <fstream>
#include <optional>
#include <rapidjson/istreamwrapper.h>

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
	{"i_var", R_SYNTAX_HIGHLIGHT_TYPE_GLOBAL_VARIABLE},
	// {"i_var", R_SYNTAX_HIGHLIGHT_TYPE_LOCAL_VARIABLE},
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
	std::ostringstream planecode;
	std::vector<RCodeMetaItem> annotations;
	std::optional<ut64> lastAddr;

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
			size_t bpos = planecode.tellp();
			planecode << token["val"].GetString();
			size_t epos = planecode.tellp();

			if (lastAddr.has_value()) {
				RCodeMetaItem item{};
				item.type = R_CODEMETA_TYPE_OFFSET;
				item.offset.offset = *lastAddr;
				item.start = bpos;
				item.end = epos;
				annotations.push_back(item);
			}

			auto highlight = highlightTypeForToken(token["kind"].GetString());
			if (highlight) {
				RCodeMetaItem item{};
				item.type = R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT;
				item.syntax_highlight.type = *highlight;
				item.start = bpos;
				item.end = epos;
				annotations.push_back(item);
			}
		}
		else {
			throw DecompilationError("malformed RetDec JSON output");
		}
	}

	auto code = r_codemeta_new(planecode.str().c_str());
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
