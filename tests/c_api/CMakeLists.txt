cmake_minimum_required(VERSION 3.20)

add_executable(test_c_api test_c_api.c)
target_link_libraries(test_c_api PRIVATE fast_task fast_task_sanitizers)
target_include_directories(test_c_api PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${CMAKE_BINARY_DIR}/generated_include
)
set_target_properties(test_c_api PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
)
if(NOT FAST_TASK_SANITIZERS AND NOT (MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
    if(CMAKE_C_COMPILER_ID STREQUAL CMAKE_CXX_COMPILER_ID)
        set_property(TARGET test_c_api PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
        set_property(TARGET test_c_api PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_link_options(test_c_api PRIVATE
            $<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>>:-flto=thin>
        )
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_link_options(test_c_api PRIVATE
            $<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>>:-flto>
        )
    endif()
endif()
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT MSVC)
    target_compile_options(test_c_api PRIVATE -Wall -Wextra -Wpedantic)
elseif(MSVC)
    target_compile_options(test_c_api PRIVATE /W3)
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        target_compile_options(test_c_api PRIVATE /experimental:c11atomics)
    endif()
endif()
if(NOT FAST_TASK_DISABLE_IO_TESTS)
    target_compile_definitions(test_c_api PRIVATE FT_TEST_ENABLE_IO=1)
endif()

add_test(NAME CApiTest.PureC11EndToEnd COMMAND test_c_api)
set_tests_properties(CApiTest.PureC11EndToEnd PROPERTIES TIMEOUT 30)
