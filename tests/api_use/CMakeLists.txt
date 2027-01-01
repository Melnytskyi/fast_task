cmake_minimum_required(VERSION 3.20)

function(add_api_use_c_example TARGET_NAME TEST_NAME SOURCE_FILE)
    add_executable(${TARGET_NAME} ${SOURCE_FILE})
    target_link_libraries(${TARGET_NAME} PRIVATE fast_task fast_task_sanitizers)
    target_include_directories(${TARGET_NAME} PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${CMAKE_BINARY_DIR}/generated_include
    )
    set_target_properties(${TARGET_NAME} PROPERTIES
        C_STANDARD 11
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    if(NOT FAST_TASK_SANITIZERS AND NOT (MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
        if(CMAKE_C_COMPILER_ID STREQUAL CMAKE_CXX_COMPILER_ID)
            set_property(TARGET ${TARGET_NAME} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
            set_property(TARGET ${TARGET_NAME} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
        elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            target_link_options(${TARGET_NAME} PRIVATE
                $<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>>:-flto=thin>
            )
        elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_link_options(${TARGET_NAME} PRIVATE
                $<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>>:-flto>
            )
        endif()
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT MSVC)
        target_compile_options(${TARGET_NAME} PRIVATE -Wall -Wextra -Wpedantic)
    elseif(MSVC)
        target_compile_options(${TARGET_NAME} PRIVATE /W3)
        if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
            target_compile_options(${TARGET_NAME} PRIVATE /experimental:c11atomics)
        endif()
    endif()
    if(NOT FAST_TASK_DISABLE_IO_TESTS)
        target_compile_definitions(${TARGET_NAME} PRIVATE FT_TEST_ENABLE_IO=1)
    endif()
    add_test(NAME ${TEST_NAME} COMMAND ${TARGET_NAME})
    set_tests_properties(${TEST_NAME} PROPERTIES TIMEOUT 30)
endfunction()

function(add_api_use_cxx_example TARGET_NAME TEST_NAME SOURCE_FILE)
    add_executable(${TARGET_NAME} ${SOURCE_FILE})
    target_link_libraries(${TARGET_NAME} PRIVATE fast_task fast_task_sanitizers)
    target_include_directories(${TARGET_NAME} PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${CMAKE_BINARY_DIR}/generated_include
    )
    set_target_properties(${TARGET_NAME} PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    if(NOT FAST_TASK_SANITIZERS AND NOT (MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
        set_property(TARGET ${TARGET_NAME} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
        set_property(TARGET ${TARGET_NAME} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
    endif()
    if(MSVC)
        target_compile_options(${TARGET_NAME} PRIVATE /utf-8 /W3 /wd4100)
    else()
        target_compile_options(${TARGET_NAME} PRIVATE -Wall -Wextra -Wpedantic)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
            target_compile_options(${TARGET_NAME} PRIVATE -mcx16)
        endif()
    endif()
    if(NOT FAST_TASK_DISABLE_IO_TESTS)
        target_compile_definitions(${TARGET_NAME} PRIVATE FT_TEST_ENABLE_IO=1)
    endif()
    add_test(NAME ${TEST_NAME} COMMAND ${TARGET_NAME})
    set_tests_properties(${TEST_NAME} PROPERTIES TIMEOUT 30)
endfunction()

add_api_use_c_example(api_use_c_foreign_coroutine ApiUse.CForeignCoroutine c_foreign_coroutine.c)
add_api_use_c_example(api_use_c_basics_and_sync ApiUse.CBasicsAndSync c_basics_and_sync.c)
add_api_use_cxx_example(api_use_cpp_tasks_and_sync ApiUse.CppTasksAndSync cpp_tasks_and_sync.cpp)
add_api_use_cxx_example(api_use_cpp_coroutines_and_foreign ApiUse.CppCoroutinesAndForeign cpp_coroutines_and_foreign.cpp)
add_api_use_cxx_example(api_use_cpp_file_and_net ApiUse.CppFileAndNet cpp_file_and_net.cpp)
