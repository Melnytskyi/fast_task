
option(FAST_TASK_STATIC "Enable static build for fast task library" ON)
option(FAST_TASK_BUILD_TESTS "Build the test suite" OFF)
option(FAST_TASK_BUILD_BENCHMARKS "Build the benchmark suite" OFF)
option(FAST_TASK_BUILD_MODULE "Build the optional C++20 module wrapper (import fast_task;)" OFF)
option(FAST_TASK_DISABLE_IO_TESTS "Disable I/O tests" OFF)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  option(FAST_TASK_ENABLE_IO_URING "Enable io_uring backend on Linux" ON)
else()
  option(FAST_TASK_ENABLE_IO_URING "Enable io_uring backend on Linux" OFF)
endif()
option(FAST_TASK_ENABLE_DEBUG_API "Enable the debugging and introspection API" OFF)
option(FAST_TASK_ENABLE_ABORT_IF_ALREADY_STARTED "Abort if the task already started" OFF)
option(FAST_TASK_ENABLE_ABORT_IF_NEVER_STARTED "Abort if task's destructor called before the task even started" OFF)
option(FAST_TASK_ENABLE_PREEMPTIVE_SCHEDULER "Enables time sliced preemption for tasks, the tasks should use interrupt_unsafe_region on regions where preemption should be disabled." OFF)
if(WIN32 AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|ARM64|arm64|aarch64)$")
    set(_ft_default_thread_interrupt OFF)
elseif(NOT WIN32 AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(_ft_default_thread_interrupt OFF)
else()
    set(_ft_default_thread_interrupt ON)
endif()
option(FAST_TASK_INCLUDE_THREAD_INTERRUPT_CODE "Allows the code to stop the thread and execute custom function on top of its stack, doesn't have effect if FAST_TASK_ENABLE_PREEMPTIVE_SCHEDULER enabled" ${_ft_default_thread_interrupt})
unset(_ft_default_thread_interrupt)
option(FAST_TASK_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(FAST_TASK_NATIVE_ARCH "Enable host-specific ISA optimizations (-march=native / AVX2)" OFF)
option(FAST_TASK_ENABLE_IPO "Enable Interprocedural Optimization (LTO) on static fast_task builds (always enabled for shared Release builds)" OFF)
set(FAST_TASK_PGO "OFF" CACHE STRING "Profile-Guided Optimization mode: OFF, GENERATE, USE")
set_property(CACHE FAST_TASK_PGO PROPERTY STRINGS "OFF" "GENERATE" "USE")
if(NOT FAST_TASK_PGO MATCHES "^(OFF|GENERATE|USE)$")
  message(FATAL_ERROR "FAST_TASK_PGO must be one of: OFF, GENERATE, USE (got '${FAST_TASK_PGO}').")
endif()
set(FAST_TASK_PGO_DIR "${CMAKE_BINARY_DIR}/pgo-profiles" CACHE PATH "Directory for PGO profile data")

set(FAST_TASK_SANITIZERS "" CACHE STRING
  "Comma- or semicolon-separated sanitizers to enable for fast_task and its tests (e.g. address, undefined, thread, address,undefined).")
if(FAST_TASK_SANITIZERS AND MSVC AND CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  string(REPLACE "," ";" _ft_san_check "${FAST_TASK_SANITIZERS}")
  if("undefined" IN_LIST _ft_san_check AND NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
  endif()
  unset(_ft_san_check)
endif()

set(FAST_TASK_GUARD_PAGE_COUNT 1 CACHE STRING
  "Number of PROT_NONE (Linux) / PAGE_GUARD (Windows) pages placed at the bottom of each task stack. Set to 0 to disable guard pages entirely.")
if(NOT FAST_TASK_GUARD_PAGE_COUNT MATCHES "^[0-9]+$")
  message(FATAL_ERROR "FAST_TASK_GUARD_PAGE_COUNT must be a non-negative integer.")
endif()

set(FAST_TASK_TASK_TRANSFERS_LIMIT 8 CACHE 
STRING 
"Limits the count of the cooperative task transfers without making the context switch
  - 0: No limit, the task can be transferred any number of times.
  - N: The task can only be transferred N times, after that the transfer requests would be ignored.")

if(NOT FAST_TASK_TASK_TRANSFERS_LIMIT MATCHES "^[0-9]+$")
  message(FATAL_ERROR "FAST_TASK_TASK_TRANSFERS_LIMIT must be a non-negative integer.")
endif()

set(FAST_TASK_MAX_EXECUTORS 1024 CACHE STRING "Limits the max amount of work stealing entries")

if(NOT FAST_TASK_MAX_EXECUTORS MATCHES "^[0-9]+$")
  message(FATAL_ERROR "FAST_TASK_MAX_EXECUTORS must be a non-negative integer.")
endif()

set(FAST_TASK_BINDED_MAX_SLOTS 64 CACHE STRING "Max threads per binded pool")

if(NOT FAST_TASK_BINDED_MAX_SLOTS MATCHES "^[0-9]+$")
  message(FATAL_ERROR "FAST_TASK_BINDED_MAX_SLOTS must be a non-negative integer.")
endif()

set(FAST_TASK_MAX_STEAL_ATTEMPTS 3 CACHE STRING "Limits count of steal attempts from random worker")

if(NOT FAST_TASK_MAX_STEAL_ATTEMPTS MATCHES "^[0-9]+$")
  message(FATAL_ERROR "FAST_TASK_MAX_STEAL_ATTEMPTS must be a non-negative integer.")
endif()

set(FAST_TASK_TIMER_PRECISION "1ms" CACHE 
STRING 
"Timer wheel precision and resolution: 1us (microsecond), 1ms (millisecond), 10ms (decisecond)
  - 1us: 1 microsecond ticks. Uses platform hi-res timer if available, otherwise spin loop with _mm_pause.
  - 1ms: 1 millisecond ticks. Standard precision.
  - 10ms: 10 millisecond ticks. Low-precision, low-overhead. Good for infrequent timers.")

set_property(CACHE FAST_TASK_TIMER_PRECISION PROPERTY STRINGS "1us" "1ms" "10ms")
if(NOT FAST_TASK_TIMER_PRECISION MATCHES "^(1us|1ms|10ms)$")
  message(FATAL_ERROR "FAST_TASK_TIMER_PRECISION must be one of: 1us, 1ms, 10ms (got '${FAST_TASK_TIMER_PRECISION}').")
endif()

set(FAST_TASK_HARDENING "AUTO" CACHE STRING
  "Runtime contract hardening level: AUTO, NONE, FAST, EXTENSIVE, DEBUG
  - AUTO: EXTENSIVE when FAST_TASK_BUILD_TESTS=ON or Debug/RelWithDebInfo; FAST in Release/MinSizeRel
  - NONE: Zero contract/misuse checks beyond OS/IO & C ABI boundaries
  - FAST: O(1) local-memory traps only (0 extra TLS/atomic/global-lock overhead)
  - EXTENSIVE: Owner/switch/unjoined checks
  - DEBUG: Diagnostic checks, full futex destructor scans, exception-across-switch check")
set_property(CACHE FAST_TASK_HARDENING PROPERTY STRINGS "AUTO" "NONE" "FAST" "EXTENSIVE" "DEBUG")
if(NOT FAST_TASK_HARDENING MATCHES "^(AUTO|NONE|FAST|EXTENSIVE|DEBUG)$")
  message(FATAL_ERROR "FAST_TASK_HARDENING must be one of: AUTO, NONE, FAST, EXTENSIVE, DEBUG (got '${FAST_TASK_HARDENING}').")
endif()

set(FAST_TASK_EXCEPTION_POLICY "NONE" CACHE 
STRING 
"Sets the exception handling policy for context switches:
  - NONE: No checks.
  - CHECK: abort if a context switch occurs in catch block or in other exception handling stage. (Has performance cost)")

set_property(CACHE FAST_TASK_EXCEPTION_POLICY PROPERTY STRINGS "NONE" "CHECK")
if(NOT FAST_TASK_EXCEPTION_POLICY MATCHES "^(NONE|CHECK)$")
  message(FATAL_ERROR "FAST_TASK_EXCEPTION_POLICY must be one of: NONE, CHECK (got '${FAST_TASK_EXCEPTION_POLICY}').")
endif()



set(FAST_TASK_PREEMPT_BACKGROUND_BASIC_QUANTUM_NS "15 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_LOW_BASIC_QUANTUM_NS "30 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_LOWER_BASIC_QUANTUM_NS "40 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_NORMAL_BASIC_QUANTUM_NS "80 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_HIGHER_BASIC_QUANTUM_NS "90 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_HIGH_BASIC_QUANTUM_NS "120 * 1000000" CACHE STRING "Sets the preemption time slicing config")

set(FAST_TASK_PREEMPT_BACKGROUND_MAX_QUANTUM_NS "30 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_LOW_MAX_QUANTUM_NS "60 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_LOWER_MAX_QUANTUM_NS "80 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_NORMAL_MAX_QUANTUM_NS "160 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_HIGHER_MAX_QUANTUM_NS "180 * 1000000" CACHE STRING "Sets the preemption time slicing config")
set(FAST_TASK_PREEMPT_HIGH_MAX_QUANTUM_NS "240 * 1000000" CACHE STRING "Sets the preemption time slicing config")

mark_as_advanced(FAST_TASK_ENABLE_PREEMPTIVE_SCHEDULER)
mark_as_advanced(FAST_TASK_EXCEPTION_POLICY)
mark_as_advanced(FAST_TASK_TASK_TRANSFERS_LIMIT)
mark_as_advanced(FAST_TASK_GUARD_PAGE_COUNT)
mark_as_advanced(FAST_TASK_TIMER_PRECISION)
mark_as_advanced(FAST_TASK_PREEMPT_BACKGROUND_BASIC_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_LOW_BASIC_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_LOWER_BASIC_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_NORMAL_BASIC_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_HIGHER_BASIC_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_HIGH_BASIC_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_BACKGROUND_MAX_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_LOW_MAX_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_LOWER_MAX_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_NORMAL_MAX_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_HIGHER_MAX_QUANTUM_NS)
mark_as_advanced(FAST_TASK_PREEMPT_HIGH_MAX_QUANTUM_NS)