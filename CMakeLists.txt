cmake_minimum_required(VERSION 3.0.2...3.31)
project(cryptolens C)

option(CRYPTOLENS_ENABLE_ML_DSA "Enable RSA and ML-DSA license verification with OpenSSL 3.5+" OFF)
option(CRYPTOLENS_USE_WINHTTP "Use WinHTTP instead of libcurl on Windows" OFF)
option(CRYPTOLENS_BUILD_TESTS "Build the license verification tests" OFF)

if(CRYPTOLENS_ENABLE_ML_DSA)
  find_package(OpenSSL 3.5 REQUIRED)
else()
  find_package(OpenSSL)
endif()

set(cryptolens_sources
  src/cryptolens.c
  src/data_object.c
  src/decode_base64.c
  src/error.c
  src/machine_code_computer_static.c
  src/response_parser_cJSON.c
  src/signature_verifier_openssl.c
  third_party/cJSON/cJSON.c
  third_party/openbsd/base64.c
  third_party/openbsd/strlcpy.c)

if(WIN32 AND CRYPTOLENS_USE_WINHTTP)
  list(APPEND cryptolens_sources src/request_handler_winhttp.c)
  set(cryptolens_http_library winhttp)
else()
  list(APPEND cryptolens_sources src/request_handler_curl.c)
  set(cryptolens_http_library curl)
endif()

if(CRYPTOLENS_ENABLE_ML_DSA)
  list(APPEND cryptolens_sources src/license_server_ml_dsa.c)
endif()

add_library(cryptolens STATIC ${cryptolens_sources})
target_include_directories(cryptolens PUBLIC include PRIVATE third_party/cJSON)
if(TARGET OpenSSL::Crypto)
  target_link_libraries(cryptolens PRIVATE OpenSSL::Crypto)
else()
  target_link_libraries(cryptolens PRIVATE crypto ssl)
endif()

target_link_libraries(cryptolens PRIVATE ${cryptolens_http_library})

if(CRYPTOLENS_ENABLE_ML_DSA)
  target_compile_definitions(cryptolens PUBLIC CRYPTOLENS_ENABLE_ML_DSA)
endif()

if(CRYPTOLENS_BUILD_TESTS)
  if(NOT CRYPTOLENS_ENABLE_ML_DSA)
    message(FATAL_ERROR "The signature tests require CRYPTOLENS_ENABLE_ML_DSA=ON")
  endif()
  enable_testing()
  find_program(NODE_EXECUTABLE node)
  if(NOT NODE_EXECUTABLE)
    message(FATAL_ERROR "Install Node.js 24.7 or later for the test server")
  endif()
  add_executable(license_test tests/license_test.c)
  target_link_libraries(license_test PRIVATE cryptolens)
  add_test(NAME licenses COMMAND "${NODE_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/licenses.mjs" $<TARGET_FILE:license_test>)
  set_tests_properties(licenses PROPERTIES TIMEOUT 90)

  # Resolve the HTTP functions from the disabled handler before the static library.
  add_executable(disabled_test tests/disabled_test.c src/request_handler_disabled.c)
  target_link_libraries(disabled_test PRIVATE cryptolens)
  add_test(NAME disabled_api COMMAND disabled_test)
endif()
