cmake_minimum_required(VERSION 3.16)

project(ZBTCCore
    VERSION 0.1.0
    DESCRIPTION "Standalone ZBTC node core written in C"
    LANGUAGES C
)

include(CTest)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(zbtc_core_options INTERFACE)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(zbtc_core_options INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
        -Wstrict-prototypes
    )
elseif(MSVC)
    target_compile_options(zbtc_core_options INTERFACE /W4)
endif()

add_library(zbtc_core STATIC
    src/bytes.c
)
target_include_directories(zbtc_core PUBLIC include)
target_link_libraries(zbtc_core PUBLIC zbtc_core_options)

add_executable(zbtc-node
    src/main.c
)
target_link_libraries(zbtc-node PRIVATE zbtc_core)

if(BUILD_TESTING)
    add_executable(zbtc-core-tests
        tests/test_version.c
        tests/test_bytes.c
    )
    target_link_libraries(zbtc-core-tests PRIVATE zbtc_core)
    add_test(NAME zbtc-core-tests COMMAND zbtc-core-tests)
endif()
