# Included from the app root CMakeLists.txt, which owns the SDK subdirectory,
# LedgerUT and the `app` coverage library.
set(SRC_DIR ${PROJECT_SOURCE_DIR}/src)
set(FAKES_DIR ${CMAKE_CURRENT_SOURCE_DIR}/fakes)

set(FAKE_SOURCES
    ${FAKES_DIR}/fake_assert.c
    ${FAKES_DIR}/fake_sdk.c
    ${FAKES_DIR}/fake_io.c
)

# SDK sources linked as is
list(APPEND FAKE_SOURCES
    ${LEDGER_SDK_ROOT}/lib_standard_app/bip32.c
    ${LEDGER_SDK_ROOT}/lib_standard_app/buffer.c
    ${LEDGER_SDK_ROOT}/lib_standard_app/read.c
    ${LEDGER_SDK_ROOT}/lib_standard_app/varint.c
    ${LEDGER_SDK_ROOT}/lib_standard_app/write.c
)

# Key, PIN and DO handling shared by the tests on the main commands
set(CORE_SOURCES
    ${SRC_DIR}/gpg_data.c
    ${SRC_DIR}/gpg_gen.c
    ${SRC_DIR}/gpg_init.c
    ${SRC_DIR}/gpg_io.c
    ${SRC_DIR}/gpg_mse.c
    ${SRC_DIR}/gpg_pin.c
)

# SDK services replaced by CMock mocks
set(CRYPTO_MOCK_HEADERS
    ${LEDGER_SDK_ROOT}/include/os_random.h
    ${LEDGER_SDK_ROOT}/include/os_utils.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_aes.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_aes_gcm.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_ecfp.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_hash.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_math.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_rng.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_rsa.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_sha256.h
    ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_sha3.h
)

set(UT_INCLUDE_DIRS
    ${FAKES_DIR}
    ${LEDGER_APP_INCLUDE_DIRS}
    ${UT_INCLUDE_DIRS_SDK}
    ${LEDGER_SDK_ROOT}/lib_cxng/src
)

set(UT_COMPILE_DEFS
    ${UT_COMPILE_DEFS_SDK}
    SPEC_VERSION="3.3.1"
)

#######################################################################
#                        LedgerUT test suites                         #
#######################################################################
ledger_unit_tests_add_test(
    NAME         test_io
    SOURCES      ${SRC_DIR}/gpg_io.c
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_data
    SOURCES      ${CORE_SOURCES}
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${CRYPTO_MOCK_HEADERS}
                 ${SRC_DIR}/gpg_ux.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_pin
    SOURCES      ${SRC_DIR}/gpg_pin.c
                 ${SRC_DIR}/gpg_io.c
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${LEDGER_SDK_ROOT}/include/os_utils.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_hash.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_sha256.h
                 ${SRC_DIR}/gpg_ux.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_dispatch
    SOURCES      ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${SRC_DIR}/gpg_api.h
                 ${SRC_DIR}/gpg_ux.h
                 ${LEDGER_SDK_ROOT}/lib_standard_app/main_std_app.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_pso
    SOURCES      ${SRC_DIR}/gpg_pso.c
                 ${CORE_SOURCES}
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${CRYPTO_MOCK_HEADERS}
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_ecdh.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_ecdsa.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_eddsa.h
                 ${SRC_DIR}/gpg_ux.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_backup
    SOURCES      ${FAKES_DIR}/fake_digest.c
                 ${CORE_SOURCES}
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${CRYPTO_MOCK_HEADERS}
                 ${SRC_DIR}/gpg_ux.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_gen
    SOURCES      ${FAKES_DIR}/fake_digest.c
                 ${CORE_SOURCES}
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${CRYPTO_MOCK_HEADERS}
                 ${SRC_DIR}/gpg_ux.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_mse
    SOURCES      ${SRC_DIR}/gpg_mse.c
                 ${SRC_DIR}/gpg_io.c
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_select
    SOURCES      ${SRC_DIR}/gpg_select.c
                 ${SRC_DIR}/gpg_mse.c
                 ${SRC_DIR}/gpg_io.c
                 ${SRC_DIR}/gpg_pin.c
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${LEDGER_SDK_ROOT}/include/os_utils.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_hash.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_sha256.h
                 ${SRC_DIR}/gpg_ux.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_challenge
    SOURCES      ${FAKES_DIR}/fake_digest.c
                 ${SRC_DIR}/gpg_challenge.c
                 ${SRC_DIR}/gpg_io.c
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_hash.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_math.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_rng.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_sha256.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_sha3.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_init
    SOURCES      ${SRC_DIR}/gpg_init.c
                 ${SRC_DIR}/gpg_io.c
                 ${SRC_DIR}/gpg_mse.c
                 ${SRC_DIR}/gpg_pin.c
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${LEDGER_SDK_ROOT}/include/os_utils.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_hash.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_rng.h
                 ${LEDGER_SDK_ROOT}/lib_cxng/include/lcx_sha256.h
                 ${SRC_DIR}/gpg_ux.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)

ledger_unit_tests_add_test(
    NAME         test_ux
    SOURCES      ${SRC_DIR}/gpg_ux.c
                 ${SRC_DIR}/gpg_ux_msg.c
                 ${FAKES_DIR}/fake_vars.c
                 ${FAKE_SOURCES}
    MOCK_HEADERS ${SRC_DIR}/gpg_api.h
                 ${LEDGER_SDK_ROOT}/lib_nbgl/include/nbgl_use_case.h
                 ${LEDGER_SDK_ROOT}/lib_nbgl/include/nbgl_layout.h
                 ${LEDGER_SDK_ROOT}/lib_standard_app/main_std_app.h
    INCLUDE_DIRS ${UT_INCLUDE_DIRS}
    COMPILE_DEFS ${UT_COMPILE_DEFS}
)
