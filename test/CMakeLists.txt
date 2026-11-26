cmake_minimum_required(VERSION 3.16)
project(card_emulator_pivot_host LANGUAGES C CXX)

# Ubuntu host test harness for the card-emulator engine
# (ce_emulate / ce_profile / ce_isodep) -- no Arduino, no PN532, no SPIFFS.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

option(CE_COVERAGE "Instrument engine sources with gcov (--coverage)" ON)
option(CE_HOST_SYSTEM_MBEDTLS
       "Use system mbedTLS (must be >= 3.x: ce_icc.h uses the 1-arg rsa_init)" OFF)

set(PIVOT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/..)
get_filename_component(PIVOT_DIR ${PIVOT_DIR} ABSOLUTE)

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

# ---------------------------------------------------------------- googletest
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_Declare(
  googletest
  URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz)
FetchContent_MakeAvailable(googletest)

# ------------------------------------------------------------------- mbedTLS
# ce_icc.h calls mbedtls_rsa_init(&rsa) with one argument -> mbedTLS 3.x API
# (what ESP32 Arduino core 3.x ships). Ubuntu 22.04's libmbedtls-dev is 2.28,
# which does not compile, so by default we build mbedTLS 3.6 from source.
if(CE_HOST_SYSTEM_MBEDTLS)
  find_path(MBEDTLS_INCLUDE_DIR mbedtls/rsa.h)
  find_library(MBEDCRYPTO_LIBRARY mbedcrypto)
  if(NOT MBEDTLS_INCLUDE_DIR OR NOT MBEDCRYPTO_LIBRARY)
    message(FATAL_ERROR "system mbedTLS requested but not found "
                        "(apt install libmbedtls-dev, needs >= 3.x)")
  endif()
  add_library(ce_mbedcrypto INTERFACE)
  target_include_directories(ce_mbedcrypto INTERFACE ${MBEDTLS_INCLUDE_DIR})
  target_link_libraries(ce_mbedcrypto INTERFACE ${MBEDCRYPTO_LIBRARY})
else()
  set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
  set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
  set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
  set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
  set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
  set(GEN_FILES OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(
    mbedtls
    URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2)
  FetchContent_MakeAvailable(mbedtls)
  add_library(ce_mbedcrypto INTERFACE)
  target_link_libraries(ce_mbedcrypto INTERFACE mbedcrypto)
endif()

# -------------------------------------------------------------------- engine
# Real engine sources, compiled with -DCE_HOST_TEST.
add_library(ce_engine STATIC
  ${PIVOT_DIR}/ce_emulate.cpp
  ${PIVOT_DIR}/ce_profile.cpp
  ${PIVOT_DIR}/ce_isodep.cpp)
# Host stubs (Arduino / NFC / log / fake PN532).
add_library(ce_host_stubs STATIC
  log_stub.cpp
  nfc_stub.cpp
  pn532_stub.cpp)

foreach(t ce_engine ce_host_stubs)
  target_compile_features(${t} PUBLIC cxx_std_17)
  target_compile_definitions(${t} PUBLIC CE_HOST_TEST ARDUINO=100)
  # test/ first so <Arduino.h>, <Adafruit_PN532.h>, "nfc_stub.h" resolve here
  target_include_directories(${t} PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${PIVOT_DIR})
  target_compile_options(${t} PRIVATE -Wall -Wextra -Wno-unused-function -Wno-sign-compare)
endforeach()
target_link_libraries(ce_engine PUBLIC ce_host_stubs ce_mbedcrypto)

if(CE_COVERAGE)
  target_compile_options(ce_engine PRIVATE --coverage -O0 -fno-inline)
  target_link_options(ce_engine PUBLIC --coverage)
endif()

# --------------------------------------------------------------------- tests
# Packed T6P5 blobs from card_images/**/*.xml (python card_image_parse.py) so the
# C++ engine is also exercised against the real card images.
find_package(Python3 COMPONENTS Interpreter REQUIRED)
if(EXISTS ${PIVOT_DIR}/.venv/bin/python)
  set(CE_PYTHON ${PIVOT_DIR}/.venv/bin/python)
else()
  set(CE_PYTHON ${Python3_EXECUTABLE})
endif()
set(CE_BLOB_DIR ${CMAKE_CURRENT_BINARY_DIR}/blobs)
file(GLOB_RECURSE CE_KIT_XML CONFIGURE_DEPENDS ${PIVOT_DIR}/card_images/*.xml)
add_custom_command(
  OUTPUT ${CE_BLOB_DIR}/.stamp
  COMMAND ${CE_PYTHON} ${CMAKE_CURRENT_SOURCE_DIR}/pack_images.py
          ${PIVOT_DIR}/card_images ${CE_BLOB_DIR}
  COMMAND ${CMAKE_COMMAND} -E touch ${CE_BLOB_DIR}/.stamp
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/pack_images.py
          ${PIVOT_DIR}/card_image_parse.py ${CE_KIT_XML}
  COMMENT "Packing card_images/**/*.xml into T6P5 blobs")
add_custom_target(ce_blobs DEPENDS ${CE_BLOB_DIR}/.stamp)

enable_testing()
# Flattened layout: gtest sources are test_*.cpp next to stubs (*_stub.cpp).
file(GLOB CE_TEST_SRC CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/test_*.cpp)
add_executable(ce_host_tests ${CE_TEST_SRC})
target_link_libraries(ce_host_tests PRIVATE ce_engine GTest::gtest_main)
target_compile_definitions(ce_host_tests PRIVATE
  CE_TEST_BLOB_DIR="${CE_BLOB_DIR}")
target_compile_options(ce_host_tests PRIVATE -Wall -Wextra)
add_dependencies(ce_host_tests ce_blobs)

add_test(NAME ce_host_tests COMMAND ce_host_tests)
