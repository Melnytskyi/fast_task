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

target_link_libraries(benchmark_runner PRIVATE fast_task)
target_include_directories(benchmark_runner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${PROJECT_SOURCE_DIR}/benchmark
)
set_target_properties(benchmark_runner PROPERTIES
    CXX_STANDARD 23
    CXX_EXTENSIONS OFF
)
if(NOT (MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
    set_property(TARGET benchmark_runner PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
    set_property(TARGET benchmark_runner PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
endif()

if(MSVC)
    target_compile_options(benchmark_runner PRIVATE /utf-8 /W3 /wd4100)
endif()

