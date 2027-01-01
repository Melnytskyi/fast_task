
add_library(fast_task_dependencies INTERFACE)
find_package(Threads REQUIRED)
target_link_libraries(fast_task_dependencies INTERFACE Threads::Threads)
#cpptrace
set(FAST_TASK_CPPTRACE_BUNDLED OFF)
if(FAST_TASK_ENABLE_DEBUG_API)
    find_package(cpptrace CONFIG)
    if(NOT cpptrace_FOUND)
        set(FAST_TASK_CPPTRACE_BUNDLED ON)
        FetchContent_Declare(
            cpptrace
            GIT_REPOSITORY https://github.com/jeremy-rifkin/cpptrace.git
            GIT_TAG        3db8da80111171c219ab5839905771386bee06b3 # v1.0.4
        )
        FetchContent_MakeAvailable(cpptrace)
    endif()
    target_link_libraries(fast_task_dependencies INTERFACE cpptrace::cpptrace)
endif()

#BOOST::context
set(FAST_TASK_BOOST_BUNDLED OFF)
set(BOOST_INCLUDE_LIBRARIES context)
if(WIN32 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64|aarch64)$")
    set(BOOST_CONTEXT_IMPLEMENTATION "winfib" CACHE STRING "Boost.Context implementation" FORCE)
endif()
find_package(Boost CONFIG COMPONENTS context)
if(NOT Boost_FOUND)
    set(FAST_TASK_BOOST_BUNDLED ON)
    cmake_policy(PUSH)
    if(POLICY CMP0135)
        cmake_policy(SET CMP0135 NEW)
    endif()

    FetchContent_Declare(
        Boost
        URL "https://github.com/boostorg/boost/releases/download/boost-1.90.0/boost-1.90.0-cmake.tar.xz"
        URL_HASH SHA256=aca59f889f0f32028ad88ba6764582b63c916ce5f77b31289ad19421a96c555f
    )
    FetchContent_MakeAvailable(Boost)
    cmake_policy(POP)
endif()
target_link_libraries(fast_task_dependencies INTERFACE Boost::context)
target_include_directories(fast_task_dependencies INTERFACE ${Boost_INCLUDE_DIRS})
unset(BOOST_INCLUDE_LIBRARIES)

#concurrentqueue
find_package(concurrentqueue CONFIG)
if(NOT concurrentqueue_FOUND)
    set(_ft_saved_policy_ver_min "${CMAKE_POLICY_VERSION_MINIMUM}")
    if(COMMAND cmake_diagnostic)
        cmake_diagnostic(PUSH)
        cmake_diagnostic(SET CMD_DEPRECATED IGNORE RECURSE)
    else()
        set(_ft_saved_warn_deprecated "${CMAKE_WARN_DEPRECATED}")
        set(_ft_had_warn_deprecated OFF)
        if(DEFINED CMAKE_WARN_DEPRECATED)
            set(_ft_had_warn_deprecated ON)
        endif()
        set(CMAKE_WARN_DEPRECATED OFF CACHE BOOL "" FORCE)
    endif()
    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.31" AND NOT DEFINED CMAKE_POLICY_VERSION_MINIMUM)
        set(CMAKE_POLICY_VERSION_MINIMUM "3.5")
        set(_ft_set_policy_ver_min ON)
    else()
        set(_ft_set_policy_ver_min OFF)
    endif()
    FetchContent_Declare(
        concurrentqueue
        GIT_REPOSITORY https://github.com/cameron314/concurrentqueue.git
        GIT_TAG        9afb99746f0f5fc94ac8aef737053ae0481ba8d1 # v1.0.5
        SOURCE_SUBDIR  _ft_skip_auto_subdir
    )
    FetchContent_MakeAvailable(concurrentqueue)
    add_subdirectory("${concurrentqueue_SOURCE_DIR}" "${concurrentqueue_BINARY_DIR}")
    if(_ft_set_policy_ver_min)
        unset(CMAKE_POLICY_VERSION_MINIMUM)
    else()
        set(CMAKE_POLICY_VERSION_MINIMUM "${_ft_saved_policy_ver_min}")
    endif()
    if(COMMAND cmake_diagnostic)
        cmake_diagnostic(POP)
    else()
        if(_ft_had_warn_deprecated)
            set(CMAKE_WARN_DEPRECATED "${_ft_saved_warn_deprecated}" CACHE BOOL "" FORCE)
        else()
            unset(CMAKE_WARN_DEPRECATED CACHE)
        endif()
        unset(_ft_saved_warn_deprecated)
        unset(_ft_had_warn_deprecated)
    endif()
    unset(_ft_saved_policy_ver_min)
    unset(_ft_set_policy_ver_min)
    if(NOT TARGET concurrentqueue::concurrentqueue)
        add_library(concurrentqueue::concurrentqueue ALIAS concurrentqueue)
    endif()
    file(GLOB _cq_public_headers "${concurrentqueue_SOURCE_DIR}/*.h")
    set(_cq_gen_dir "${CMAKE_CURRENT_BINARY_DIR}/generated_includes")
    file(MAKE_DIRECTORY "${_cq_gen_dir}/concurrentqueue/moodycamel")
    file(COPY ${_cq_public_headers} DESTINATION "${_cq_gen_dir}/concurrentqueue/moodycamel")
    set(CONCURRENTQUEUE_EXTRA_INCLUDE_DIR "${_cq_gen_dir}")
endif()
target_link_libraries(fast_task_dependencies INTERFACE concurrentqueue::concurrentqueue)
target_include_directories(fast_task_dependencies INTERFACE ${concurrentqueue_INCLUDE_DIRS} ${CONCURRENTQUEUE_EXTRA_INCLUDE_DIR})
unset(CONCURRENTQUEUE_EXTRA_INCLUDE_DIR)



if(UNIX)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Fallback runtime atomics for non-x86_64/TSan builds (x86_64 release uses inline -mcx16 DWCAS)
        target_link_libraries(fast_task_dependencies INTERFACE atomic)

        #liburing
        if(FAST_TASK_ENABLE_IO_URING)
            find_package(PkgConfig QUIET)
            if(PkgConfig_FOUND)
                pkg_check_modules(LIBURING IMPORTED_TARGET liburing)
            endif()
            if(LIBURING_FOUND)
                target_include_directories(fast_task_dependencies INTERFACE ${LIBURING_INCLUDE_DIRS})
                target_link_libraries(fast_task_dependencies INTERFACE PkgConfig::LIBURING)
                set(FAST_TASK_LIBURING_LINK_TYPE "pkg_config")
            else()
                find_path(LIBURING_INCLUDE_DIR NAMES liburing.h)
                find_library(LIBURING_LIBRARY NAMES uring liburing)
                if(LIBURING_INCLUDE_DIR AND LIBURING_LIBRARY)
                    add_library(fast_task_liburing UNKNOWN IMPORTED)
                    set_target_properties(fast_task_liburing PROPERTIES
                        IMPORTED_LOCATION "${LIBURING_LIBRARY}"
                        INTERFACE_INCLUDE_DIRECTORIES "${LIBURING_INCLUDE_DIR}"
                    )
                    target_include_directories(fast_task_dependencies INTERFACE "${LIBURING_INCLUDE_DIR}")
                    target_link_libraries(fast_task_dependencies INTERFACE fast_task_liburing)
                    set(FAST_TASK_LIBURING_LINK_TYPE "system")
                else()
                    include(ExternalProject)
                    set(_ft_liburing_archive "${CMAKE_CURRENT_BINARY_DIR}/liburing-prefix/src/liburing/src/liburing.a")
                    ExternalProject_Add(
                        liburing
                        GIT_REPOSITORY https://github.com/axboe/liburing.git
                        GIT_TAG        liburing-2.13
                        CONFIGURE_COMMAND <SOURCE_DIR>/configure
                        BUILD_COMMAND make -C <SOURCE_DIR> src/liburing.a
                        INSTALL_COMMAND ""
                        BUILD_IN_SOURCE 1
                        BUILD_BYPRODUCTS "${_ft_liburing_archive}"
                    )
                    ExternalProject_Get_Property(liburing SOURCE_DIR)
                    file(MAKE_DIRECTORY "${SOURCE_DIR}/src/include")
                    add_library(fast_task_liburing STATIC IMPORTED)
                    set_target_properties(fast_task_liburing PROPERTIES
                        IMPORTED_LOCATION "${SOURCE_DIR}/src/liburing.a"
                        INTERFACE_INCLUDE_DIRECTORIES "${SOURCE_DIR}/src/include"
                    )
                    add_dependencies(fast_task_liburing liburing)
                    target_include_directories(fast_task_dependencies INTERFACE "${SOURCE_DIR}/src/include")
                    add_dependencies(fast_task_dependencies liburing)
                    target_link_libraries(fast_task_dependencies INTERFACE fast_task_liburing)
                    set(FAST_TASK_LIBURING_LINK_TYPE "external")
                    set(FAST_TASK_LIBURING_ARCHIVE "${SOURCE_DIR}/src/liburing.a")
                endif()
            endif()
        endif()
    endif()

    #c-ares (all POSIX: Linux, macOS, FreeBSD, OpenBSD, NetBSD)
    set(FAST_TASK_CARES_BUNDLED OFF)
    find_package(c-ares CONFIG)
    if(NOT c-ares_FOUND)
        set(FAST_TASK_CARES_BUNDLED ON)
        set(CARES_STATIC ON CACHE BOOL "" FORCE)
        set(CARES_SHARED OFF CACHE BOOL "" FORCE)
        set(CARES_INSTALL OFF CACHE BOOL "" FORCE)
        set(CARES_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            c_ares
            GIT_REPOSITORY https://github.com/c-ares/c-ares.git
            GIT_TAG        d3a507e920e7af18a5efb7f9f1d8044ed4750013 # v1.34.5
        )
        FetchContent_MakeAvailable(c_ares)
        if(TARGET c-ares AND NOT FAST_TASK_STATIC)
            set_target_properties(c-ares PROPERTIES POSITION_INDEPENDENT_CODE ON)
        endif()
    endif()
    target_link_libraries(fast_task_dependencies INTERFACE c-ares::cares)
    target_include_directories(fast_task_dependencies INTERFACE ${c-ares_INCLUDE_DIRS})

    #valgrind
    find_path(VALGRIND_INCLUDE_DIR valgrind/valgrind.h)
    if(VALGRIND_INCLUDE_DIR)
        target_include_directories(fast_task_dependencies INTERFACE ${VALGRIND_INCLUDE_DIR})
    else()
        target_include_directories(fast_task_dependencies INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/valgrind-stubs)
    endif()
endif()