cmake_minimum_required(VERSION 3.13)

project(libsv2 VERSION 0.1.0 LANGUAGES C)

# Built on its own, or inside another project with add_subdirectory(), as
# DATUM Gateway does: then the tests, -Werror and the install rules are off
# unless asked for, and nothing here changes the parent's settings.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
	set(LIBSV2_TOP_LEVEL ON)
else()
	set(LIBSV2_TOP_LEVEL OFF)
endif()

option(LIBSV2_BUILD_TESTS "Build the unit tests" ${LIBSV2_TOP_LEVEL})
option(LIBSV2_BUILD_TOOLS "Build the pool and miner simulators the end-to-end tests run" ${LIBSV2_TOP_LEVEL})
set(LIBSV2_SRI_PEER "" CACHE FILEPATH "The sri_peer binary built from interop/, for the interop test against SRI's crates")
option(LIBSV2_WERROR "Treat warnings as errors" ${LIBSV2_TOP_LEVEL})
option(LIBSV2_INSTALL "Install the library, its headers and libsv2.pc" ${LIBSV2_TOP_LEVEL})
option(LIBSV2_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBSV2_SODIUM REQUIRED libsodium)
# ElligatorSwift arrived in libsecp256k1 0.4.0; distribution packages older
# than that (Ubuntu 24.04 ships 0.2.0) cannot do the Stratum V2 handshake.
pkg_check_modules(LIBSV2_SECP256K1 REQUIRED libsecp256k1>=0.4.0)

include(CheckIncludeFile)
set(CMAKE_REQUIRED_INCLUDES ${LIBSV2_SECP256K1_INCLUDE_DIRS})
check_include_file(secp256k1_ellswift.h LIBSV2_HAVE_SECP256K1_ELLSWIFT_H)
unset(CMAKE_REQUIRED_INCLUDES)
if(NOT LIBSV2_HAVE_SECP256K1_ELLSWIFT_H)
	message(FATAL_ERROR "libsecp256k1 was built without the ellswift module; rebuild it with -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON")
endif()

set(LIBSV2_WARNINGS -Wall -Wextra -Wshadow -Wvla -Wstrict-prototypes -Wmissing-prototypes -Wpointer-arith -Wcast-qual -Wformat=2)
if(LIBSV2_WERROR)
	list(APPEND LIBSV2_WARNINGS -Werror)
endif()

set(LIBSV2_HEADERS
	src/sv2_base58.h
	src/sv2_codec.h
	src/sv2_crypto.h
	src/sv2_frame.h
	src/sv2_keyfile.h
	src/sv2_msg_common.h
	src/sv2_msg_mining.h
	src/sv2_noise.h
	src/sv2_types.h
)

add_library(sv2 STATIC
	src/sv2_base58.c
	src/sv2_codec.c
	src/sv2_crypto_sodium.c
	src/sv2_frame.c
	src/sv2_keyfile.c
	src/sv2_msg_common.c
	src/sv2_msg_mining.c
	src/sv2_noise.c
)
add_library(libsv2::sv2 ALIAS sv2)
# C11 is the floor: the code has to build with ESP-IDF's toolchain as well
# as with whatever DATUM Gateway builds with.
set_target_properties(sv2 PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
target_include_directories(sv2 PUBLIC
	$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
	$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/libsv2>
	${LIBSV2_SODIUM_INCLUDE_DIRS} ${LIBSV2_SECP256K1_INCLUDE_DIRS})
target_link_directories(sv2 PUBLIC ${LIBSV2_SODIUM_LIBRARY_DIRS} ${LIBSV2_SECP256K1_LIBRARY_DIRS})
target_link_libraries(sv2 PUBLIC ${LIBSV2_SODIUM_LIBRARIES} ${LIBSV2_SECP256K1_LIBRARIES})
target_compile_options(sv2 PRIVATE ${LIBSV2_WARNINGS} ${LIBSV2_SODIUM_CFLAGS_OTHER} ${LIBSV2_SECP256K1_CFLAGS_OTHER})

if(LIBSV2_SANITIZE)
	set(LIBSV2_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
	target_compile_options(sv2 PUBLIC ${LIBSV2_SAN_FLAGS})
	target_link_options(sv2 PUBLIC ${LIBSV2_SAN_FLAGS})
endif()

if(LIBSV2_BUILD_TESTS)
	enable_testing()
	add_executable(sv2_tests src/sv2_tests.c)
	set_target_properties(sv2_tests PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
		# a libsecp256k1 installed in a prefix is found without LD_LIBRARY_PATH
		BUILD_RPATH "${LIBSV2_SECP256K1_LIBRARY_DIRS};${LIBSV2_SODIUM_LIBRARY_DIRS}")
	target_link_libraries(sv2_tests PRIVATE sv2)
	target_compile_options(sv2_tests PRIVATE ${LIBSV2_WARNINGS})
	add_test(NAME unit COMMAND sv2_tests)
endif()

# A pool and a mining device on libsv2, blocking and single connection: the
# end-to-end tests run them against each other and against SRI's crates.
if(LIBSV2_BUILD_TOOLS)
	find_package(Threads REQUIRED)
	set(LIBSV2_TOOL_HELPERS tools/sv2_tool_net.c tools/sv2_share.c tools/sv2_sha256.c)
	add_executable(sv2_pool_sim tools/sv2_pool_sim.c ${LIBSV2_TOOL_HELPERS})
	add_executable(sv2_miner_sim tools/sv2_miner_sim.c ${LIBSV2_TOOL_HELPERS})
	foreach(tool sv2_pool_sim sv2_miner_sim)
		set_target_properties(${tool} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
			BUILD_RPATH "${LIBSV2_SECP256K1_LIBRARY_DIRS};${LIBSV2_SODIUM_LIBRARY_DIRS}")
		target_link_libraries(${tool} PRIVATE sv2 Threads::Threads)
		target_compile_options(${tool} PRIVATE ${LIBSV2_WARNINGS})
	endforeach()
	if(LIBSV2_BUILD_TESTS)
		add_test(NAME end_to_end COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/end_to_end.sh $<TARGET_FILE:sv2_pool_sim> $<TARGET_FILE:sv2_miner_sim>)
		# against SRI's crates; see interop/README.md
		if(LIBSV2_SRI_PEER)
			add_test(NAME interop COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/interop.sh $<TARGET_FILE:sv2_pool_sim> $<TARGET_FILE:sv2_miner_sim> ${LIBSV2_SRI_PEER})
		endif()
	endif()
endif()

if(LIBSV2_INSTALL)
	install(TARGETS sv2 ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
	install(FILES ${LIBSV2_HEADERS} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libsv2)
	# libsv2.pc finds its prefix from where it is installed, so an install
	# with `cmake --install <dir> --prefix <other>` still gives the right paths
	if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}" OR IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
		set(LIBSV2_PC_PREFIX "${CMAKE_INSTALL_PREFIX}")
		set(LIBSV2_PC_LIBDIR "${CMAKE_INSTALL_FULL_LIBDIR}")
		set(LIBSV2_PC_INCLUDEDIR "${CMAKE_INSTALL_FULL_INCLUDEDIR}/libsv2")
	else()
		string(REGEX REPLACE "[^/]+" ".." LIBSV2_PC_UP "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
		set(LIBSV2_PC_PREFIX "\${pcfiledir}/${LIBSV2_PC_UP}")
		set(LIBSV2_PC_LIBDIR "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
		set(LIBSV2_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}/libsv2")
	endif()
	configure_file(libsv2.pc.in ${CMAKE_CURRENT_BINARY_DIR}/libsv2.pc @ONLY)
	install(FILES ${CMAKE_CURRENT_BINARY_DIR}/libsv2.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endif()
