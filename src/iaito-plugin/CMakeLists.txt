set(IAITO_PLUGIN_INCLUDE ${PROJECT_SOURCE_DIR}/include/iaito-plugin)

set(SOURCE
	${IAITO_PLUGIN_INCLUDE}/core_plugin.h
	core_plugin.cpp
)

set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets)

add_library(r2retdec_iaito MODULE ${SOURCE})
target_compile_definitions(r2retdec_iaito PRIVATE R2RETDEC_VERSION="${PROJECT_VERSION}")
target_compile_features(r2retdec_iaito PRIVATE cxx_std_20)

target_link_libraries(r2retdec_iaito PRIVATE
	r2retdec_runtime
	Qt6::Widgets
	Iaito::Iaito
)

if(APPLE)
	set_target_properties(r2retdec_iaito PROPERTIES SUFFIX ".dylib")
	target_link_options(r2retdec_iaito PRIVATE "LINKER:-undefined,dynamic_lookup"
		"LINKER:-exported_symbol,_qt_plugin_instance" "LINKER:-exported_symbol,_qt_plugin_query_metadata_v2")

elseif(WIN32)
	target_link_options(r2retdec_iaito PRIVATE -FORCE:UNRESOLVED)
endif()

install(TARGETS r2retdec_iaito DESTINATION "${IAITO_INSTALL_PLUGDIR}" COMPONENT r2retdec-iaito)
