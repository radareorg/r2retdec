/**
 * @file include/r2plugin/r2cgen.h
 * @brief C code generation and token marking.
 * @copyright (c) 2020 Avast Software, licensed under the MIT license.
 */

#ifndef RETDEC_R2PLUGIN_R2CGEN_H
#define RETDEC_R2PLUGIN_R2CGEN_H

#include <map>
#include <optional>
#include <set>
#include <rapidjson/document.h>

#include <r_codemeta.h>
#include <r_config.h>
#include <retdec/config/config.h>

namespace retdec {
namespace r2plugin {

class R2CGenerator {
public:
	R2CGenerator(const config::Config &config, RConfig *settings);
	RCodeMeta* generateOutput(const std::string &rdoutJson) const;

protected:
	RCodeMeta* provideAnnotations(const rapidjson::Document &root) const;
	std::optional<RSyntaxHighlightType> highlightTypeForToken(const std::string &token) const;

private:
	static std::map<const std::string, RSyntaxHighlightType> _hig2token;
	std::map<std::string, ut64> functions;
	std::map<std::string, ut64> globals;
	std::map<ut64, std::pair<ut64, std::set<std::string>>> functionArguments;
	bool showHeader;
	bool showPrototypes;
	bool showSections;
	bool showMetadata;
};

}
}

#endif /*RETDEC_R2PLUGIN_R2CGEN_H*/
