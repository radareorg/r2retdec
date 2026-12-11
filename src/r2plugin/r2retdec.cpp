#include <chrono>
#include <cstdlib>
#include <functional>
#include <fstream>
#include <mutex>
#include <sstream>

#include <r_core.h>
#include <retdec/retdec/retdec.h>
#include <retdec/utils/binary_path.h>
#include <retdec/utils/io/log.h>
#include <retdec/config/config.h>
#include <retdec/config/parameters.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "r2plugin/r2retdec.h"
#include "r2plugin/r2cgen.h"

#include "decompiler-config.h"

using namespace retdec::utils::io;

namespace retdec {
namespace r2plugin {

/**
 * Fetches the directory for output to be saved to.
 *
 * User can specify DEC_SAVE_DIR environment variable to dynamically
 * customize behavior of this function.
 *
 * If DEC_SAVE_DIR is not specified the temporary direcotry is returned
 * by calling fs::temp_directory_path.
 *
 * @throws DecompilationError In case when no the provided directory does
 *                            not exist or it is not possible to create
 *                            temporary directory DecompilationError is
 *                            thrown.
 */
fs::path getOutDirPath(const fs::path &suffix)
{
	std::error_code err;

	auto outDirRaw = getenv("DEC_SAVE_DIR");
	std::string outDir(outDirRaw != nullptr ? outDirRaw : "");
	if (!outDir.empty()) {
		auto outDirPath = fs::path(outDir);
		if (!is_directory(outDirPath, err)) {
			throw DecompilationError(
				"invalid $DEC_SAVE_DIR: not a directory: "
				+outDir
			);
		}

		if (!suffix.empty()) {
			outDirPath /= suffix;
			fs::create_directories(outDirPath);
		}

		return outDirPath;
	}

	auto tmpDir = fs::temp_directory_path(err);

	if (tmpDir.string() == "") {
		// This is a fallback solution for situation when user does
		// not have TMPDIR environment variable set. In this case the
		// standard function `temp_directory_path` seems to not
		// be able to find the /tmp directory and thus return
		// empty string with error code. This was reported
		// to happen only on linux systems with standard /tmp
		// directory and only when this method is called from r2 console.
		tmpDir = fs::path("/tmp");
		if (!is_directory(tmpDir, err)) {
			throw DecompilationError(
				"cannot find a temporary directory on the system. "
				"Please specify a temporary directory by setting "
				"$TMPDIR or $DEC_SAVE_DIR."
			);
		}
	}

	if (!suffix.empty()) {
		tmpDir /= suffix;
		fs::create_directories(tmpDir);
	}

	return tmpDir;
}

/**
 * @brief Reads hash from file provided as parameter.
 */
std::string loadHashString(const fs::path& cachePath)
{
	std::string cacheFileString;

	if (!fs::is_regular_file(cachePath))
		return "";

	std::ifstream cacheFile(cachePath);

	cacheFile >> cacheFileString;

	cacheFile.close();
	return cacheFileString;
}

/**
 * @brief Constructs hash from RD config.
 */
static std::string cacheHash(const config::Config& config)
{
	// RetDec automatically sets time and date to the JSON
	// config. This is not really wanted as each change of time
	// or date will trigger decompilation. Until RetDec provides
	// API without this we need to manually set time and date
	// to constant string.
	rapidjson::Document d;
	d.Parse(config.generateJsonString());

	d.RemoveMember("time");
	d.RemoveMember("date");

	rapidjson::StringBuffer buffer;
	rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
	d.Accept(writer);

	const auto& input = config.parameters.getInputFile();
	auto modified = std::chrono::duration_cast<std::chrono::nanoseconds>(
		fs::last_write_time(input).time_since_epoch());
	std::ostringstream hash;
	// Older cached JSON lacks literal storage addresses.
	hash << "2-" << std::hex << std::hash<std::string>{}(buffer.GetString())
		<< '-' << fs::file_size(input) << '-' << modified.count();
	return hash.str();
}

fs::path getHashPath(const fs::path& configPath)
{
	return fs::path(configPath).replace_filename(".rd_hash");
}

/**
 * @brief Tries to find and load default RetDec configuration file.
 *
 * Default configuration is installed with this plugin on default
 * location.
 */
static fs::path pluginDirectory()
{
	// Resolve support files relative to the loaded module, including manual installs.
	static const char anchor = 0;
#ifdef _WIN32
	HMODULE module = nullptr;
	if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
			reinterpret_cast<LPCWSTR>(&anchor), &module)) {
		wchar_t path[32768];
		DWORD length = GetModuleFileNameW(module, path, sizeof(path) / sizeof(*path));
		if (length && length < sizeof(path) / sizeof(*path)) {
			return fs::canonical(fs::path(path)).parent_path();
		}
	}
#else
	Dl_info info{};
	if (dladdr(&anchor, &info) && info.dli_fname) {
		return fs::canonical(info.dli_fname).parent_path();
	}
#endif
	throw DecompilationError("cannot locate the RetDec plugin library");
}

static config::Config loadDefaultConfig()
{
	auto rdConf = retdec::config::Config::fromJsonString(DefaultConfigJSON);
	rdConf.parameters.fixRelativePaths(pluginDirectory().string());
#ifdef R2RETDEC_SYSTEM_SUPPORT_DIR
	if (!fs::is_directory(rdConf.parameters.getOrdinalNumbersDirectory())) {
		fs::path support(R2RETDEC_SYSTEM_SUPPORT_DIR);
		rdConf.parameters.setOrdinalNumbersDirectory((support/"ordinals").string());
		rdConf.parameters.libraryTypeInfoPaths.clear();
		for (const char *name: {"arm.json", "cstdlib.json", "linux.json", "windows.json", "windrivers.json"}) {
			rdConf.parameters.libraryTypeInfoPaths.insert((support/"types"/name).string());
		}
		rdConf.parameters.cryptoPatternPaths.clear();
		for (const char *name: {"signsrch", "signsrch_regex"}) {
			fs::path rule = support/"generic"/"yara_patterns"/"signsrch"/name;
			rule.replace_extension(".yarac");
			if (!fs::is_regular_file(rule)) {
				rule.replace_extension(".yara");
			}
			if (fs::is_regular_file(rule)) {
				rdConf.parameters.cryptoPatternPaths.insert(rule.string());
			}
		}
	}
#endif

	return rdConf;
}

std::string cacheName(const common::Function& fnc)
{
	std::ostringstream hexAddr;
	hexAddr << std::hex << fnc.getStart();
	return "function-"+hexAddr.str();
}

config::Config createConfig(const R2Database& binInfo, const std::string& cacheSuffix)
{
	auto config = loadDefaultConfig();

	// Fetch binary name -> will be used for caching
	std::string binName = binInfo.fetchFilePath();

	// Create hex from bin name
	std::ostringstream str;
	str << std::hex << std::hash<std::string>{}(binName);

	auto outName = fs::path("r2retdec")/str.str()/cacheSuffix;

	auto outDir = getOutDirPath(outName);

	auto decpath = outDir/"rd_dec.json";
	auto outpath = outDir/"rd_out.log";
	auto errpath = outDir/"rd_err.log";
	auto outconfig = outDir/"rd_config.json";

	config.parameters.setInputFile(binName);
	config.parameters.setOutputFile(decpath.string());
	config.parameters.setOutputConfigFile(outconfig.string());
	config.parameters.setOutputFormat("json-human");
	config.parameters.setIsVerboseOutput(true);
	config.parameters.setLogFile(outpath.string());
	config.parameters.setErrFile(errpath.string());

	return config;
}

static std::mutex retdecMutex;

static void resetRetDecLoggers()
{
	Log::set(Log::Type::Info, Logger::Ptr(new Logger(std::cout)));
	Log::set(Log::Type::Error, Logger::Ptr(new Logger(std::cerr)));
}

void importControlFlow(const R2Database& binInfo)
{
	std::lock_guard<std::mutex> lock(retdecMutex);
	auto config = createConfig(binInfo, "control-flow");
	common::FunctionSet functions;
	Log::set(Log::Type::Info, Logger::Ptr(new FileLogger(config.parameters.getLogFile())));
	try {
		retdec::disassemble(config.parameters.getInputFile(), &functions);
	} catch (...) {
		resetRetDecLoggers();
		throw;
	}
	resetRetDecLoggers();
	for (const auto& function: functions) {
		if (!function.basicBlocks.empty()) {
			binInfo.setFunction(function, false);
		}
	}
}

CodeMetaPtr decompile(config::Config& config, bool useCache, RConfig *settings)
{
	std::lock_guard<std::mutex> lock(retdecMutex);

	try {
		R2CGenerator generator(config, settings);
		const auto& outputPath = config.parameters.getOutputFile();
		auto hashPath = getHashPath(config.parameters.getOutputConfigFile());
		auto hash = useCache ? cacheHash(config) : std::string();
		if (useCache && fs::is_regular_file(outputPath) && loadHashString(hashPath) == hash) {
			try {
				return CodeMetaPtr(generator.generateOutput(outputPath), r_codemeta_free);
			} catch (const DecompilationError&) {
				// Regenerate incomplete or invalid cached output.
			}
		}
		fs::remove(hashPath);
		fs::remove(outputPath);

		// Interface uses non-const config.

		if (auto rc = retdec::decompile(config)) {
			throw DecompilationError(
				"decompilation ended with error code "
				+ std::to_string(rc) +
				", see " + config.parameters.getErrFile()
			);
		}

		// RetDec redirects its global loggers to the configured output files.
		resetRetDecLoggers();

		CodeMetaPtr code(generator.generateOutput(outputPath), r_codemeta_free);
		if (useCache) {
			std::ofstream(hashPath) << hash;
		}
		return code;
	}
	catch (const std::exception &err) {
		resetRetDecLoggers();
		Log::error() << "decompilation error: " << err.what() << std::endl;
	}
	catch (...) {
		resetRetDecLoggers();
		Log::error() << "an unknown decompilation error occurred" << std::endl;
	}

	return CodeMetaPtr(nullptr, r_codemeta_free);
}

/**
 * This function is to get RCodeMeta to pass it to Iaito's decompiler widget.
 */
R_API RCodeMeta* decompile(RCore *core, ut64 addr)
{
	R2Database binInfo(*core);

	auto fnc = binInfo.fetchFunction(addr);
	auto config = createConfig(binInfo, cacheName(fnc));
	config.parameters.selectedRanges.insert(fnc);
	config.parameters.setIsSelectedDecodeOnly(true);

	binInfo.fetchFunctionsAndGlobals(config);

	return decompile(config, true, core->config).release();
}

}
}
