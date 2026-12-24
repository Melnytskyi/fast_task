cmake_minimum_required(VERSION 3.20)

include(cmake/version.cmake)
project(fast_task VERSION ${FAST_TASK_VERSION} LANGUAGES CXX C)

include(GenerateExportHeader)
include(FetchContent)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

include(cmake/Options.cmake)
include(cmake/CompilerOptions.cmake)
include(cmake/Dependencies.cmake)

set(FT_DEBUG_API_ENABLED ${FAST_TASK_ENABLE_DEBUG_API})
if(FAST_TASK_INCLUDE_THREAD_INTERRUPT_CODE OR FAST_TASK_ENABLE_PREEMPTIVE_SCHEDULER)
  set(FT_INCLUDE_THREAD_INTERRUPT_CODE ON)
else()
  set(FT_INCLUDE_THREAD_INTERRUPT_CODE OFF)
endif()
set(FT_ENABLE_ABORT_IF_ALREADY_STARTED ${FAST_TASK_ENABLE_ABORT_IF_ALREADY_STARTED})
set(FT_ENABLE_ABORT_IF_NEVER_STARTED ${FAST_TASK_ENABLE_ABORT_IF_NEVER_STARTED})
set(FT_ENABLE_PREEMPTIVE_SCHEDULER ${FAST_TASK_ENABLE_PREEMPTIVE_SCHEDULER})
set(FT_EXCEPTION_POLICY_CHECK OFF)
set(FT_EXCEPTION_POLICY_PRESERVE OFF)
if(FAST_TASK_EXCEPTION_POLICY STREQUAL "CHECK")
  set(FT_EXCEPTION_POLICY_CHECK ON)
elseif(FAST_TASK_EXCEPTION_POLICY STREQUAL "PRESERVE")
  set(FT_EXCEPTION_POLICY_PRESERVE ON)
endif()
set(FT_HAS_HIRES_TIMER OFF)
if(FAST_TASK_TIMER_PRECISION STREQUAL "1us")
  set(FT_CFG_TIMER_PRECISION 1)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR WIN32 OR APPLE)
    set(FT_HAS_HIRES_TIMER ON)
  endif()
elseif(FAST_TASK_TIMER_PRECISION STREQUAL "10ms")
  set(FT_CFG_TIMER_PRECISION 10000)
else()
  set(FT_CFG_TIMER_PRECISION 1000)
endif()

set(FAST_TASK_GENERATED_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated_include")
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.hpp.in"
  "${FAST_TASK_GENERATED_INCLUDE_DIR}/fast_task/version.hpp"
  @ONLY
)
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/config.hpp.in"
  "${FAST_TASK_GENERATED_INCLUDE_DIR}/fast_task/config.hpp"
  @ONLY
)

add_subdirectory(src)

target_link_libraries(fast_task PRIVATE $<BUILD_INTERFACE:fast_task_flags>)
target_link_libraries(fast_task PRIVATE $<BUILD_INTERFACE:fast_task_dependencies>)
if(FAST_TASK_STATIC)
  target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:Threads::Threads>)
  if(NOT FAST_TASK_BOOST_BUNDLED)
    set(FAST_TASK_EXPORT_FIND_BOOST ON)
    target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:Boost::context>)
  else()
    set(FAST_TASK_EXPORT_FIND_BOOST OFF)
    get_target_property(_ft_boost_target Boost::context ALIASED_TARGET)
    if(NOT _ft_boost_target)
      set(_ft_boost_target Boost::context)
    endif()
    get_target_property(_ft_boost_type "${_ft_boost_target}" TYPE)
    if(NOT _ft_boost_type STREQUAL "STATIC_LIBRARY")
      message(FATAL_ERROR "Bundled Boost::context must be STATIC_LIBRARY when FAST_TASK_STATIC=ON (got ${_ft_boost_type}).")
    endif()
    set(_ft_boost_name "${CMAKE_STATIC_LIBRARY_PREFIX}fast_task_boost_context${CMAKE_STATIC_LIBRARY_SUFFIX}")
    install(FILES $<TARGET_FILE:Boost::context> DESTINATION ${CMAKE_INSTALL_LIBDIR} RENAME "${_ft_boost_name}")
    target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:$<INSTALL_PREFIX>/${CMAKE_INSTALL_LIBDIR}/${_ft_boost_name}>)
  endif()
  if(FAST_TASK_ENABLE_DEBUG_API)
    if(NOT FAST_TASK_CPPTRACE_BUNDLED)
      set(FAST_TASK_EXPORT_FIND_CPPTRACE ON)
      target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:cpptrace::cpptrace>)
    else()
      set(FAST_TASK_EXPORT_FIND_CPPTRACE OFF)
      get_target_property(_ft_cpptrace_target cpptrace::cpptrace ALIASED_TARGET)
      if(NOT _ft_cpptrace_target)
        set(_ft_cpptrace_target cpptrace::cpptrace)
      endif()
      get_target_property(_ft_cpptrace_type "${_ft_cpptrace_target}" TYPE)
      if(NOT _ft_cpptrace_type STREQUAL "STATIC_LIBRARY")
        message(FATAL_ERROR "Bundled cpptrace::cpptrace must be STATIC_LIBRARY when FAST_TASK_STATIC=ON (got ${_ft_cpptrace_type}).")
      endif()
      set(_ft_cpptrace_name "${CMAKE_STATIC_LIBRARY_PREFIX}fast_task_cpptrace${CMAKE_STATIC_LIBRARY_SUFFIX}")
      install(FILES $<TARGET_FILE:cpptrace::cpptrace> DESTINATION ${CMAKE_INSTALL_LIBDIR} RENAME "${_ft_cpptrace_name}")
      target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:$<INSTALL_PREFIX>/${CMAKE_INSTALL_LIBDIR}/${_ft_cpptrace_name}>)
    endif()
  else()
    set(FAST_TASK_EXPORT_FIND_CPPTRACE OFF)
  endif()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:atomic>)
    if(NOT FAST_TASK_CARES_BUNDLED)
      set(FAST_TASK_EXPORT_FIND_CARES ON)
      target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:c-ares::cares>)
    else()
      set(FAST_TASK_EXPORT_FIND_CARES OFF)
      get_target_property(_ft_cares_target c-ares::cares ALIASED_TARGET)
      if(NOT _ft_cares_target)
        set(_ft_cares_target c-ares::cares)
      endif()
      get_target_property(_ft_cares_type "${_ft_cares_target}" TYPE)
      if(_ft_cares_type STREQUAL "SHARED_LIBRARY")
        install(FILES $<TARGET_FILE:c-ares::cares> DESTINATION ${CMAKE_INSTALL_LIBDIR})
        target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:$<INSTALL_PREFIX>/${CMAKE_INSTALL_LIBDIR}/$<TARGET_FILE_NAME:c-ares::cares>>)
      elseif(_ft_cares_type STREQUAL "STATIC_LIBRARY")
        set(_ft_cares_name "${CMAKE_STATIC_LIBRARY_PREFIX}fast_task_cares${CMAKE_STATIC_LIBRARY_SUFFIX}")
        install(FILES $<TARGET_FILE:c-ares::cares> DESTINATION ${CMAKE_INSTALL_LIBDIR} RENAME "${_ft_cares_name}")
        target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:$<INSTALL_PREFIX>/${CMAKE_INSTALL_LIBDIR}/${_ft_cares_name}>)
      else()
        message(FATAL_ERROR "Unsupported bundled c-ares::cares target type: ${_ft_cares_type}.")
      endif()
    endif()
    if(FAST_TASK_ENABLE_IO_URING)
      if(FAST_TASK_LIBURING_LINK_TYPE STREQUAL "pkg_config")
        target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:PkgConfig::LIBURING>)
      elseif(FAST_TASK_LIBURING_LINK_TYPE STREQUAL "system")
        target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:fast_task_liburing>)
      elseif(FAST_TASK_LIBURING_LINK_TYPE STREQUAL "external" AND DEFINED FAST_TASK_LIBURING_ARCHIVE)
        install(FILES "${FAST_TASK_LIBURING_ARCHIVE}" DESTINATION ${CMAKE_INSTALL_LIBDIR} RENAME libfast_task_uring.a)
        target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:$<INSTALL_PREFIX>/${CMAKE_INSTALL_LIBDIR}/libfast_task_uring.a>)
      endif()
    endif()
  else()
    set(FAST_TASK_EXPORT_FIND_CARES OFF)
  endif()
else()
  set(FAST_TASK_EXPORT_FIND_BOOST OFF)
  set(FAST_TASK_EXPORT_FIND_CPPTRACE OFF)
  set(FAST_TASK_EXPORT_FIND_CARES OFF)
  target_link_libraries(fast_task PRIVATE $<INSTALL_INTERFACE:Threads::Threads>)
endif()
target_include_directories(fast_task PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<BUILD_INTERFACE:${FAST_TASK_GENERATED_INCLUDE_DIR}>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_include_directories(fast_task PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")

target_compile_options(fast_task PUBLIC $<$<AND:$<COMPILE_LANGUAGE:CXX>,$<CXX_COMPILER_ID:MSVC>>:/Zc:__cplusplus>)

include(cmake/Module.cmake)

install(TARGETS fast_task
  EXPORT fast_taskTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/fast_task"
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(FILES
  "${CMAKE_CURRENT_SOURCE_DIR}/include/fast_task.hpp"
  "${CMAKE_CURRENT_BINARY_DIR}/src/fast_task_export.h"
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(FILES
  "${FAST_TASK_GENERATED_INCLUDE_DIR}/fast_task/version.hpp"
  "${FAST_TASK_GENERATED_INCLUDE_DIR}/fast_task/config.hpp"
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/fast_task
)

install(EXPORT fast_taskTargets
  FILE fast_taskTargets.cmake
  NAMESPACE fast_task::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fast_task
)

configure_package_config_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/fast_taskConfig.cmake.in"
  "${CMAKE_CURRENT_BINARY_DIR}/fast_taskConfig.cmake"
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fast_task
)

configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/fast_taskConfigVersion.cmake.in"
  "${CMAKE_CURRENT_BINARY_DIR}/fast_taskConfigVersion.cmake"
  @ONLY
)

install(FILES
  "${CMAKE_CURRENT_BINARY_DIR}/fast_taskConfig.cmake"
  "${CMAKE_CURRENT_BINARY_DIR}/fast_taskConfigVersion.cmake"
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fast_task
)

if(FAST_TASK_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

if(FAST_TASK_BUILD_BENCHMARKS)
    add_subdirectory(benchmark)
endif()
