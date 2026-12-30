add_executable(benchmark_runner
    benchmark_helpers.cpp
    benchmark_task_spawn.cpp
    benchmark_scheduler.cpp
    benchmark_context_switch.cpp
    benchmark_sync.cpp
    benchmark_memory.cpp
    benchmark_cpu.cpp
    benchmark_io.cpp
    benchmark_net.cpp
)

target_link_libraries(benchmark_runner PRIVATE fast_task fast_task_sanitizers)
if(UNIX AND NOT APPLE AND FAST_TASK_ENABLE_IO_URING)
    if(TARGET PkgConfig::LIBURING)
        target_link_libraries(benchmark_runner PRIVATE PkgConfig::LIBURING)
        target_compile_definitions(benchmark_runner PRIVATE FT_BENCH_HAS_LIBURING=1)
    elseif(TARGET fast_task_liburing)
        target_link_libraries(benchmark_runner PRIVATE fast_task_liburing)
        target_compile_definitions(benchmark_runner PRIVATE FT_BENCH_HAS_LIBURING=1)
    endif()
endif()
target_include_directories(benchmark_runner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${PROJECT_SOURCE_DIR}/benchmark
)
set_target_properties(benchmark_runner PROPERTIES
    CXX_STANDARD 23
    CXX_EXTENSIONS OFF
)
if(NOT FAST_TASK_SANITIZERS AND NOT (MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
    if(NOT FAST_TASK_STATIC OR FAST_TASK_ENABLE_IPO)
        set_property(TARGET benchmark_runner PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
        set_property(TARGET benchmark_runner PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
    endif()
endif()

if(MSVC)
    target_compile_options(benchmark_runner PRIVATE /utf-8 /W3 /wd4100)
endif()

