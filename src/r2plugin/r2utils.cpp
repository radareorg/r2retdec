/**
 * @file src/r2plugin/r2utils.cpp
 * @brief Specific output format utilities.
 * @copyright (c) 2020 Avast Software, licensed under the MIT license.
 */

#include <algorithm>
#include <memory>
#include <regex>
#include <set>
#include <sstream>

#include "r2plugin/r2data.h"
#include "r2plugin/r2utils.h"

using namespace retdec::r2plugin;

/**
 * Empty body for the destructor. The will forbid FormatUtils class
 * to be instanciated.
 */
FormatUtils::~FormatUtils()
{
}

/**
 * Translation map betwen C types and LLVM IR types. In future we might
 * consider using some kind of LLVM library method for this but it would
 * only include LLVM dependency (on the other hand size of this map might
 * get out of control).
 */
const std::map<const std::string, const std::string> FormatUtils::_primitives {
	{"void", "void"},
	{"char", "i8"},
	{"short", "i16"},
	{"int", "i32"},
	{"long", "i64"},
	{"size_t", "i64"},
	//{"gid_t", "i32"},
	//{"uid_t", "i32"},
	//{"pid_t", "i32"},

	{"int8_t", "i8"},
	{"int16_t", "i16"},
	{"int32_t", "i32"},
	{"int64_t", "i64"},

	{"uint8_t", "i8"},
	{"uint16_t", "i16"},
	{"uint32_t", "i32"},
	{"uint64_t", "i64"},

	{"float", "float"},
	{"double", "double"}
};

/**
 * @brief Joins vector of tokens into one string separated by delim.
 */
const std::string FormatUtils::joinTokens(const std::vector<std::string> &tokens, const std::string &delim)
{
	if (tokens.empty()) {
		return "";
	}

	std::ostringstream finalstr;
	std::copy(tokens.begin(), tokens.end()-1,
		   std::ostream_iterator<std::string>(finalstr, delim.c_str()));

	return finalstr.str()+tokens.back();
}

/**
 * @brief Splits continuous string of tokens separated by delim into vector of such tokens.
 */
std::vector<std::string> FormatUtils::splitTokens(const std::string &type, char delim)
{
	std::vector<std::string> tokensResult;
	std::istringstream iss(type);
	std::string token;

	while (getline(iss, token, delim)) {
		tokensResult.push_back(token);
	}

	return tokensResult;
}

/**
 * @brief Strips additional info from function names that is added by Radare2.
 */
std::string FormatUtils::stripName(const std::string &name)
{
	static const std::vector r2Prefix = {"sym.", "fcn.", "imp.", "__isoc99_"};

	std::string_view v = name;
	for (auto px: r2Prefix) {
		if (v.length() <= std::strlen(px))
			continue;

		if (v.compare(0, std::strlen(px), px) == 0)
			v.remove_prefix(std::strlen(px));
	}

	std::string newName(v);

	if (newName.empty() || std::all_of(newName.begin(), newName.end(), [](unsigned char c) { return std::isxdigit(c); })) {
		return "fcn_"+newName;
	}

	return newName;
}

const std::string FormatUtils::convertLlvmTypeToC(const std::string& llvmType)
{
	auto search = [llvmType](const std::pair<std::string, std::string>& v) {
		auto [_, l] = v;
		return l == llvmType;
	};

	auto it = std::find_if(_primitives.begin(), _primitives.end(), search);
	if (it == _primitives.end())
		return "void*";

	return it->first;
}

namespace {

std::string llvmArray(ut64 count, const std::string& element)
{
	return "[" + std::to_string(count) + " x " + element + "]";
}

std::string convertCType(Sdb *types, std::string type, std::set<std::string> structs, size_t depth)
{
	if (depth == 32) {
		return {};
	}
	static const std::regex qualifiers(R"(\b(const|volatile|restrict|_Atomic)\b)");
	static const std::regex array(R"(([^\[]+)\[\s*([0-9]+)\s*\](.*))");
	type = std::regex_replace(type, qualifiers, "");
	auto first = type.find_first_not_of(" \t");
	if (first == std::string::npos) {
		return {};
	}
	type = type.substr(first, type.find_last_not_of(" \t") - first + 1);

	if (type.back() == '*') {
		auto pointee = convertCType(types, type.substr(0, type.size() - 1), std::move(structs), depth + 1);
		return (pointee.empty() || pointee == "void" ? "i8" : pointee) + "*";
	}
	std::smatch dimensions;
	if (std::regex_match(type, dimensions, array)) {
		auto count = r_num_get(nullptr, dimensions[2].str().c_str());
		auto element = convertCType(types, dimensions[1].str() + dimensions[3].str(), std::move(structs), depth + 1);
		return count && count <= UINT32_MAX && !element.empty() && element != "void" ? llvmArray(count, element) : std::string();
	}
	if (type == "void" || type == "float" || type == "double") {
		return type;
	}
	if (!types) {
		return {};
	}

	std::unique_ptr<char, decltype(&free)> alias(r_type_resolve_typedef(types, type.c_str()), free);
	if (alias) {
		return convertCType(types, alias.get(), std::move(structs), depth + 1);
	}
	auto size = r_type_get_bitsize(types, type.c_str());
	const bool explicitStruct = type.compare(0, 7, "struct ") == 0;
	const bool explicitUnion = type.compare(0, 6, "union ") == 0;
	const std::string name = explicitStruct ? type.substr(7) : type;
	const auto kind = r_type_kind(types, name.c_str());
	if (!size || explicitUnion || kind == R_TYPE_UNION) {
		return {};
	}
	if (explicitStruct || kind == R_TYPE_STRUCT) {
		auto key = "struct." + name;
		const char *members = sdb_const_get(types, key.c_str(), nullptr);
		if (size % 8 || !members || !structs.insert(name).second) {
			return {};
		}
		std::vector<std::string> fields;
		ut64 end = 0;
		for (const auto& member: FormatUtils::splitTokens(members, ',')) {
			ut64 offset = 0;
			int count = 0;
			std::unique_ptr<char, decltype(&free)> field(r_type_get_member(types,
				(key + "." + member).c_str(), &offset, &count), free);
			if (!field || offset < end || offset > size / 8) {
				return {};
			}
			auto fieldBits = r_type_get_bitsize(types, field.get());
			auto elements = count > 0 ? static_cast<ut64>(count) : 1;
			if (!fieldBits || fieldBits % 8 || fieldBits / 8 > (size / 8 - offset) / elements) {
				return {};
			}
			auto fieldType = convertCType(types, field.get(), structs, depth + 1);
			if (fieldType.empty() || fieldType == "void") {
				return {};
			}
			if (offset != end) {
				fields.push_back(llvmArray(offset - end, "i8"));
			}
			fields.push_back(count > 0 ? llvmArray(elements, fieldType) : fieldType);
			end = offset + fieldBits / 8 * elements;
		}
		if (end < size / 8) {
			fields.push_back(llvmArray(size / 8 - end, "i8"));
		}
		return "<{ " + FormatUtils::joinTokens(fields, ", ") + " }>";
	}
	return size <= 128 ? "i" + std::to_string(size) : std::string();
}

} // namespace

std::string FormatUtils::convertTypeToLlvm(Sdb *types, const std::string &ctype)
{
	auto result = convertCType(types, ctype, {}, 0);
	if (result.empty()) {
		auto primitive = _primitives.find(ctype);
		if (primitive != _primitives.end()) {
			return primitive->second;
		}
	}
	return result;
}
