cmake_minimum_required(VERSION 3.16)
project(aufheber_visor VERSION 4.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(AV_BUILD_TESTS "Build security, constant-time, concurrency, and fuzz tests" ON)
option(AV_ENABLE_SANITIZERS "Enable ASan and UBSan instrumentation" OFF)

set(AV_CORE_SRCS
    third_party/aufheber_core/src/alkahest_seal.c
    third_party/aufheber_core/src/stella_v5_verifier.c
    third_party/aufheber_core/src/sol_crypto_ed25519_v5.c
)

add_library(aufheber_core OBJECT ${AV_CORE_SRCS})
target_include_directories(aufheber_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/aufheber_core/include>
)
target_compile_options(aufheber_core PRIVATE
    -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections
    -fstack-protector-strong -D_FORTIFY_SOURCE=2
    -Wall -Wextra -Werror
)

add_library(aufheber_visor STATIC src/aufheber_visor.c $<TARGET_OBJECTS:aufheber_core>)
add_library(aufheber_visor_shared SHARED src/aufheber_visor.c $<TARGET_OBJECTS:aufheber_core>)
set_target_properties(aufheber_visor_shared PROPERTIES
    OUTPUT_NAME aufheber_visor
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

foreach(tgt IN ITEMS aufheber_visor aufheber_visor_shared)
    target_include_directories(${tgt} PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/aufheber_core/include>
        $<INSTALL_INTERFACE:include/aufheber_visor>
    )
    target_compile_options(${tgt} PRIVATE
        -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections
        -fstack-protector-strong -D_FORTIFY_SOURCE=2
        -Wall -Wextra -Werror -Wformat=2 -Wshadow
    )
    target_link_libraries(${tgt} PUBLIC pthread m)
    target_link_options(${tgt} PRIVATE -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,--gc-sections)
    if(AV_ENABLE_SANITIZERS)
        target_compile_options(${tgt} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${tgt} PUBLIC -fsanitize=address,undefined)
    endif()
endforeach()

if(AV_BUILD_TESTS)
    enable_testing()

    add_executable(aufheber_visor_bench src/aufheber_visor_bench.c)
    target_link_libraries(aufheber_visor_bench PRIVATE aufheber_visor)
    target_compile_options(aufheber_visor_bench PRIVATE
        -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror -Wformat=2 -Wshadow
    )
    target_link_options(aufheber_visor_bench PRIVATE -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,--gc-sections)
    add_test(NAME security56_dudect_dad_mt_bench COMMAND aufheber_visor_bench ${CMAKE_BINARY_DIR}/bench_v4.json)

    add_executable(aufheber_visor_fuzz tests/fuzz_visor.c)
    target_compile_definitions(aufheber_visor_fuzz PRIVATE AV_FUZZ_STANDALONE)
    target_link_libraries(aufheber_visor_fuzz PRIVATE aufheber_visor)
    target_compile_options(aufheber_visor_fuzz PRIVATE
        -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror -Wformat=2 -Wshadow
    )
    target_link_options(aufheber_visor_fuzz PRIVATE -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,--gc-sections)
    add_test(NAME fuzz_100k_regression COMMAND aufheber_visor_fuzz 100000)
endif()

include(GNUInstallDirs)
install(TARGETS aufheber_visor aufheber_visor_shared
    EXPORT aufheber_visorTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(FILES
    include/aufheber_visor.h
    third_party/aufheber_core/include/alkahest_seal.h
    third_party/aufheber_core/include/stella_v5_verifier.h
    third_party/aufheber_core/include/crypto_ed25519.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/aufheber_visor
)
install(FILES aufheber-visor.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
