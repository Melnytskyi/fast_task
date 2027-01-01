file(GLOB_RECURSE SRCFILES CONFIGURE_DEPENDS "*.cpp")
if(WIN32)
  list(FILTER SRCFILES EXCLUDE REGEX "(/|^)(linux|posix|kqueue)/")
else()
  list(FILTER SRCFILES EXCLUDE REGEX "(/|^)win/")
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(FILTER SRCFILES EXCLUDE REGEX "(/|^)epoll_backend\\.cpp$")
    list(FILTER SRCFILES EXCLUDE REGEX "(/|^).*uring.*\\.cpp$")
  elseif(NOT FAST_TASK_ENABLE_IO_URING)
    list(FILTER SRCFILES EXCLUDE REGEX "(/|^).*uring.*\\.cpp$")
  endif()
  if(NOT APPLE AND NOT CMAKE_SYSTEM_NAME MATCHES "^(FreeBSD|OpenBSD|NetBSD|DragonFly)$")
    list(FILTER SRCFILES EXCLUDE REGEX "(/|^)kqueue/")
  endif()
endif()
if(WIN32 AND (FAST_TASK_INCLUDE_THREAD_INTERRUPT_CODE OR FAST_TASK_ENABLE_PREEMPTIVE_SCHEDULER) AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  enable_language(ASM_MASM)
  list(APPEND SRCFILES asm.asm)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND FAST_TASK_ENABLE_PREEMPTIVE_SCHEDULER AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
  enable_language(ASM)
  list(APPEND SRCFILES preempt_linux_x86_64.S)
endif()

if(FAST_TASK_STATIC)
  add_library(fast_task STATIC ${SRCFILES})
  target_compile_definitions(fast_task PUBLIC FT_API_STATIC)
else()
  add_library(fast_task SHARED ${SRCFILES})
endif()
add_library(fast_task::fast_task ALIAS fast_task)
target_compile_features(fast_task PUBLIC cxx_std_20)
set_target_properties(fast_task
  PROPERTIES
  CXX_STANDARD 20
  CXX_EXTENSIONS OFF
  CXX_VISIBILITY_PRESET hidden
  C_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
  VERSION ${FAST_TASK_VERSION}
  SOVERSION ${FAST_TASK_ABI_VERSION}
)
if(NOT FAST_TASK_SANITIZERS AND NOT (MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
  if(NOT FAST_TASK_STATIC OR FAST_TASK_ENABLE_IPO)
    set_property(TARGET fast_task PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
    set_property(TARGET fast_task PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
  endif()
endif()

generate_export_header(
  fast_task
  BASE_NAME fast_task
  EXPORT_MACRO_NAME FT_API
  NO_EXPORT_MACRO_NAME FT_API_LOCAL
  STATIC_DEFINE FT_API_STATIC
)
target_include_directories(fast_task PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
  $<INSTALL_INTERFACE:include>
)
if(UNIX)
  if(NOT VALGRIND_INCLUDE_DIR OR NOT EXISTS "${VALGRIND_INCLUDE_DIR}/valgrind/valgrind.h")
    target_include_directories(fast_task PRIVATE
      $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/third_party/valgrind-stubs>
    )
  endif()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND FAST_TASK_ENABLE_IO_URING)
    target_compile_definitions(fast_task PRIVATE FT_ENABLE_IO_URING=1)
  else()
    target_compile_definitions(fast_task PRIVATE FT_ENABLE_IO_URING=0)
  endif()
endif()