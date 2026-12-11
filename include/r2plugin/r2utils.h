/**
 * @file include/r2plugin/r2utils.h
 * @brief Specific output format utilities.
 * @copyright (c) 2020 Avast Software, licensed under the MIT license.
 */

#ifndef RETDEC_R2PLUGIN_R2UTILS_H
#define RETDEC_R2PLUGIN_R2UTILS_H

#include <map>
#include <string>
#include <vector>

#include <r_core.h>

namespace retdec {
namespace r2plugin {

class FormatUtils {
private:
	~FormatUtils();

public:
	static std::string convertTypeToLlvm(Sdb *types, const std::string &ctype);
	static const std::string convertLlvmTypeToC(const std::string &ctype);

	static const std::string joinTokens(
			const std::vector<std::string> &tokens,
			const std::string &delim = " ");
	static std::vector<std::string> splitTokens(
			const std::string &type,
			char delim = ' ');

	static std::string stripName(const std::string &name);

private:
	static const std::map<const std::string, const std::string> _primitives;
};

}
}

#endif /*RETDEC_R2PLUGIN_R2UTILS_H*/
