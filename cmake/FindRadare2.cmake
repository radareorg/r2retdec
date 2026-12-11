# Based on r2ghidra-dec's FindRadare2.cmake (LGPLv3).
include(FindPackageHandleStandardArgs)

if(WIN32)
	find_path(Radare2_INCLUDE_DIRS NAMES r_core.h
		HINTS "${RADARE_INSTALL_PATH}" "$ENV{HOME}/bin/prefix/radare2"
		PATH_SUFFIXES include/libr)
	if(Radare2_INCLUDE_DIRS)
		file(STRINGS "${Radare2_INCLUDE_DIRS}/r_version.h" version_line REGEX "^#define R2_VERSION ")
		string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" Radare2_VERSION "${version_line}")
	endif()

	set(Radare2_required Radare2_INCLUDE_DIRS)
	foreach(component core anal bin config cons flag util)
		find_library(Radare2_LIBRARY_${component} NAMES r_${component}
			HINTS "${RADARE_INSTALL_PATH}" "$ENV{HOME}/bin/prefix/radare2"
			PATH_SUFFIXES lib)
		list(APPEND Radare2_required Radare2_LIBRARY_${component})
		list(APPEND Radare2_LIBRARIES "${Radare2_LIBRARY_${component}}")
	endforeach()

	find_package_handle_standard_args(Radare2 REQUIRED_VARS ${Radare2_required} VERSION_VAR Radare2_VERSION)
	if(Radare2_FOUND AND NOT TARGET Radare2::libr)
		add_library(Radare2::libr INTERFACE IMPORTED)
		set_target_properties(Radare2::libr PROPERTIES
			INTERFACE_INCLUDE_DIRECTORIES "${Radare2_INCLUDE_DIRS}"
			INTERFACE_LINK_LIBRARIES "${Radare2_LIBRARIES}")
	endif()
else()
	find_package(PkgConfig REQUIRED)
	set(saved_prefix_path "${CMAKE_PREFIX_PATH}")
	if(RADARE_INSTALL_PATH)
		list(PREPEND CMAKE_PREFIX_PATH "${RADARE_INSTALL_PATH}")
	endif()
	list(APPEND CMAKE_PREFIX_PATH "$ENV{HOME}/.local" "$ENV{HOME}/bin/prefix/radare2" /usr/local)
	pkg_check_modules(Radare2 IMPORTED_TARGET r_core)
	set(CMAKE_PREFIX_PATH "${saved_prefix_path}")

	find_package_handle_standard_args(Radare2 REQUIRED_VARS Radare2_LIBRARIES Radare2_INCLUDE_DIRS
		VERSION_VAR Radare2_VERSION)
	if(Radare2_FOUND AND NOT TARGET Radare2::libr)
		add_library(Radare2::libr ALIAS PkgConfig::Radare2)
	endif()
endif()
