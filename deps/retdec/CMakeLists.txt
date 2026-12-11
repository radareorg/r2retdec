include(FetchContent)
find_package(Git REQUIRED)

if(UNIX)
	find_program(r2retdec_yara_make NAMES gmake make REQUIRED)
	set(YARA_MAKE_PROGRAM "${r2retdec_yara_make}" CACHE FILEPATH "GNU Make for bundled YARA")
endif()

set(CMAKE_POLICY_DEFAULT_CMP0135 NEW)

# RetDec v5.0 is the latest published release.
FetchContent_Declare(retdec
	GIT_REPOSITORY https://github.com/avast/retdec.git
	GIT_TAG 53e55b4b26e9b843787f0e06d867441e32b1604e
	GIT_CONFIG core.autocrlf=false
	PATCH_COMMAND "${CMAKE_COMMAND}"
		"-DGIT_EXECUTABLE=${GIT_EXECUTABLE}"
		"-DRETDEC_PATCH=${CMAKE_CURRENT_SOURCE_DIR}/retdec-5.0.patch"
		-P "${CMAKE_CURRENT_SOURCE_DIR}/apply-patch.cmake"
	EXCLUDE_FROM_ALL
)

set(RETDEC_ENABLE_RETDEC ON)
FetchContent_MakeAvailable(retdec)

function(install_retdec_support plugin_dir component)
	install(
		DIRECTORY
			"${retdec_SOURCE_DIR}/support/ordinals"
			"${retdec_SOURCE_DIR}/support/types"
		DESTINATION "${plugin_dir}/support/retdec"
		COMPONENT "${component}"
	)
	install(DIRECTORY "${retdec_SOURCE_DIR}/support/yara_patterns/signsrch"
		DESTINATION "${plugin_dir}/support/retdec/yara_patterns"
		COMPONENT "${component}")
endfunction()

install_retdec_support("${RADARE2_INSTALL_PLUGDIR}" r2retdec)
if(BUILD_IAITO_PLUGIN)
	install_retdec_support("${IAITO_INSTALL_PLUGDIR}" r2retdec-iaito)
endif()
