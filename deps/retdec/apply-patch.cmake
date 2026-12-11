execute_process(COMMAND "${GIT_EXECUTABLE}" apply --reverse --check "${RETDEC_PATCH}"
	RESULT_VARIABLE patch_applied OUTPUT_QUIET ERROR_QUIET)
if(NOT patch_applied EQUAL 0)
	execute_process(COMMAND "${GIT_EXECUTABLE}" apply "${RETDEC_PATCH}"
		COMMAND_ERROR_IS_FATAL ANY)
endif()
