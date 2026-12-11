foreach(patch
	retdec-5.0.patch
	retdec-openssl4.patch
	retdec-iterator-traits.patch
	retdec-wide-strings.patch
	retdec-android-yara.patch
	retdec-string-addresses.patch
	retdec-arm64-vector.patch
)
	set(path "${RETDEC_PATCH_DIR}/${patch}")
	execute_process(COMMAND "${GIT_EXECUTABLE}" apply --reverse --check "${path}"
		RESULT_VARIABLE patch_applied OUTPUT_QUIET ERROR_QUIET)
	if(NOT patch_applied EQUAL 0)
		execute_process(COMMAND "${GIT_EXECUTABLE}" apply "${path}"
			COMMAND_ERROR_IS_FATAL ANY)
	endif()
endforeach()
