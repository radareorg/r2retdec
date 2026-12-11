# RetDec r2plugin sources.
set(SOURCES
	r2retdec.cpp
	r2data.cpp
	r2utils.cpp
	r2cgen.cpp
	console/console.cpp
	console/data_analysis.cpp
	console/decompiler.cpp
)

add_library(r2retdec_runtime OBJECT ${SOURCES})
set_target_properties(r2retdec_runtime PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(r2retdec_runtime PUBLIC "${PROJECT_SOURCE_DIR}/include")
if(NOT BUILD_BUNDLED_RETDEC)
	get_filename_component(retdec_support "${retdec_DIR}/../support" ABSOLUTE)
	target_compile_definitions(r2retdec_runtime PRIVATE "R2RETDEC_SYSTEM_SUPPORT_DIR=\"${retdec_support}\"")
endif()

add_library(core_retdec MODULE registration.cpp)
target_compile_definitions(core_retdec PRIVATE R2RETDEC_VERSION="${PROJECT_VERSION}")

target_link_libraries(r2retdec_runtime PUBLIC
	retdec::retdec
	retdec::config
	Radare2::libr
	${CMAKE_DL_LIBS}
)
target_link_libraries(core_retdec PRIVATE r2retdec_runtime)

# RetDec registers the LLVM passes through static initializers in these archives.
set(retdec_archives "$<TARGET_FILE:retdec::bin2llvmir>" "$<TARGET_FILE:retdec::llvmir2hll>")
# radare2 can export its own Capstone API from libr_arch. Resolve RetDec's
# references against the archive it was compiled with and keep them local.
if(BUILD_BUNDLED_RETDEC AND NOT RETDEC_USE_SYSTEM_CAPSTONE)
	list(APPEND retdec_archives "${CMAKE_BINARY_DIR}/deps/install/capstone/lib/${CMAKE_STATIC_LIBRARY_PREFIX}capstone${CMAKE_STATIC_LIBRARY_SUFFIX}")
elseif(TARGET retdec::deps::capstone-libs)
	list(APPEND retdec_archives "$<TARGET_FILE:retdec::deps::capstone-libs>")
endif()

if(MSVC)
	foreach(archive IN LISTS retdec_archives)
		target_link_options(r2retdec_runtime INTERFACE "/WHOLEARCHIVE:${archive}")
	endforeach()

	set_property(TARGET core_retdec
		APPEND_STRING PROPERTY LINK_FLAGS " /FORCE:MULTIPLE"
	)
	# Increase the stack size of the created binaries on MS Windows because the
	# default value is too small. The default Linux value is 8388608 (8 MB).
	set_property(TARGET core_retdec
		APPEND_STRING PROPERTY LINK_FLAGS " /STACK:16777216"
	)
	# Allow the 32b version of bin2llvmir on Windows handle addresses larger
	# than 2 GB (up to 4 GB).
	if(CMAKE_SIZEOF_VOID_P MATCHES "4")
		set_property(TARGET core_retdec
			APPEND_STRING PROPERTY LINK_FLAGS " /LARGEADDRESSAWARE"
		)
	endif()
elseif(APPLE)
	foreach(archive IN LISTS retdec_archives)
		target_link_options(r2retdec_runtime INTERFACE "LINKER:-force_load,${archive}")
	endforeach()
else()
	list(JOIN retdec_archives "," whole_archives)
	target_link_options(r2retdec_runtime INTERFACE
		"LINKER:--whole-archive,${whole_archives},--no-whole-archive"
		"LINKER:--exclude-libs,ALL")
endif()

set_target_properties(core_retdec PROPERTIES
	PREFIX ""
)

if(APPLE)
	set_target_properties(core_retdec PROPERTIES SUFFIX ".dylib")
	target_link_options(core_retdec PRIVATE "LINKER:-exported_symbol,_radare_plugin")
endif()

install(TARGETS core_retdec DESTINATION "${RADARE2_INSTALL_PLUGDIR}" COMPONENT r2retdec)
