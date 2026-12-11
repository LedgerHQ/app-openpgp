# ****************************************************************************
#    Ledger App OpenPGP
#    (c) 2024 Ledger SAS.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
# ****************************************************************************

# The minimum CMake version is set by the SDK presets (CMakePresets.json)
cmake_minimum_required(VERSION ${LEDGER_CMAKE_MINIMUM_VERSION})

# Application version
project(app-openpgp VERSION 3.2.1 LANGUAGES C)

# PIN keypad digits in a fixed order, for the emulator tests only
option(KEYBOARD_NOT_SHUFFLED "Display the PIN keypad digits in a fixed order (tests only)" OFF)

include($ENV{BOLOS_SDK}/cmake/LedgerApp.cmake)

# The unit tests do not cover the application entry point
if(BUILD_UNIT_TESTS)
    set(UT_EXCLUDE_SOURCES src/gpg_main.c)
endif()

ledger_app(
    # Application name
    NAME        "OpenPGP"

    # Settings "Developer" line, and copyright holder ("(c) <year>" is prepended)
    AUTHOR      "Ledger"
    COPYRIGHT   "Ledger SAS"

    # Application variants
    VARIANT_PARAM APPNAME
    VARIANTS      OpenPGP

    EXCLUDE_SOURCES ${UT_EXCLUDE_SOURCES}

    # Application icons
    ICON_NANOX  icons/gpg_14px.gif
    ICON_NANOS2 icons/gpg_14px.gif
    ICON_STAX   icons/gpg_32px.gif
    ICON_FLEX   icons/gpg_40px.gif
    ICON_APEX_P icons/gpg_32px_apex.png

    # Home Screen icon of the Nano devices, generated from the App icon
    ICON_HOME_NANO glyphs/home_gpg_14px.gif

    # Application glyphs
    GLYPHS_DIR  glyphs

    # Application allowed derivation curves and paths
    CURVES      secp256k1
    PATHS       "2152157255'"

    FEATURES
        NBGL_KEYPAD
        RSA
        USB_CCID

    DISABLE
        STANDARD_WEBUSB
        STANDARD_U2F
        OS_IO_STACK_USE
)

target_compile_definitions(app PRIVATE
    SPEC_VERSION="3.3.1"
)
if(KEYBOARD_NOT_SHUFFLED)
    message(STATUS "KEYBOARD_NOT_SHUFFLED ENABLED")
    target_compile_definitions(app PRIVATE KEYBOARD_NOT_SHUFFLED)
endif()

########################################
#              Unit tests              #
########################################
if(BUILD_UNIT_TESTS)
    target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/fakes)
    add_subdirectory(tests/unit)
endif()
