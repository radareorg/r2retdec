include(FetchContent)

FetchContent_Declare(iaito
	GIT_REPOSITORY https://github.com/radareorg/iaito
	GIT_TAG master
	SOURCE_SUBDIR src
)

FetchContent_MakeAvailable(iaito)
find_path(Iaito_SOURCE_ROOT NAMES core/Iaito.h PATHS "${iaito_SOURCE_DIR}/src" NO_DEFAULT_PATH)

include(FindPackageHandleStandardArgs)

find_package_handle_standard_args(Iaito
		REQUIRED_VARS Iaito_SOURCE_ROOT
		FAIL_MESSAGE "Fetching Iaito sources failed"
)

if(Iaito_FOUND)
	set(IAITO_INCLUDE_DIRS "${Iaito_SOURCE_ROOT}" "${Iaito_SOURCE_ROOT}/common" "${Iaito_SOURCE_ROOT}/core")
	add_library(Iaito::Iaito INTERFACE IMPORTED GLOBAL)
	target_include_directories(Iaito::Iaito INTERFACE ${IAITO_INCLUDE_DIRS})
endif()
