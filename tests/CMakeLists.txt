enable_testing()

find_package(GTest CONFIG)
if(NOT GTest_FOUND)
    if(DEFINED CMAKE_MSVC_RUNTIME_LIBRARY AND CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreaded")
        set(gtest_force_shared_crt OFF CACHE BOOL "" FORCE)
    else()
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(
        GTest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG        v1.16.0
    )
    FetchContent_MakeAvailable(GTest)
endif()
include(GoogleTest)

set(FT_TESTS_ROOT ${CMAKE_CURRENT_SOURCE_DIR})

# Extra (optional) arguments after SOURCE_FILE are added to the include path. They
# let a single test reach the private headers under src/ (used by
# test_scheduler_event, which unit-tests the S1 eventcount directly).
function(add_ft_test TARGET_NAME SOURCE_FILE)
    add_executable(${TARGET_NAME} ${SOURCE_FILE} ${FT_TESTS_ROOT}/main.cpp)
    target_link_libraries(${TARGET_NAME} PRIVATE GTest::gtest_main fast_task fast_task_sanitizers)
    target_include_directories(${TARGET_NAME} PRIVATE
        ${FT_TESTS_ROOT}              # for helpers.hpp
        ${PROJECT_SOURCE_DIR}/include # library public headers
        ${ARGN}
    )
    if(NOT FAST_TASK_SANITIZERS AND NOT (MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
        if(NOT FAST_TASK_STATIC OR FAST_TASK_ENABLE_IPO)
            set_property(TARGET ${TARGET_NAME} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
            set_property(TARGET ${TARGET_NAME} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
        endif()
    endif()
    set_target_properties(${TARGET_NAME} PROPERTIES
        CXX_STANDARD 20
        CXX_EXTENSIONS OFF
    )
    if(MSVC)
        target_compile_options(${TARGET_NAME} PRIVATE /utf-8 /W3 /wd4100)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
        target_compile_options(${TARGET_NAME} PRIVATE -mcx16)
    endif()
    
    gtest_discover_tests(${TARGET_NAME} PROPERTIES TIMEOUT 30)
endfunction()

add_subdirectory(allocator)
add_subdirectory(threading)
add_subdirectory(synchronization)
add_subdirectory(scheduler)
add_subdirectory(execution)
add_subdirectory(interrupt)
add_subdirectory(switch)
add_subdirectory(stackfull)
add_subdirectory(stackless)
add_subdirectory(futures)
add_subdirectory(mixed)
add_subdirectory(e2e)
add_subdirectory(c_api)
add_subdirectory(api_use)

if(NOT FAST_TASK_DISABLE_IO_TESTS)
    add_subdirectory(io)
    add_subdirectory(network)
endif()