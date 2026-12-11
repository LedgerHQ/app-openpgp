# Unit tests

The unit tests use the SDK unit-test framework (`LedgerUT`), based on
[Unity](https://github.com/ThrowTheSwitch/Unity) and [CMock](https://github.com/ThrowTheSwitch/CMock).
It is documented in the SDK, in [cmake/USAGE.md](https://github.com/LedgerHQ/ledger-secure-sdk/blob/master/cmake/USAGE.md).

## Prerequisites

- Ruby, used by CMock to generate the mocks
- Network access on the first configuration, to fetch Unity and CMock
- lcov >= 1.14, for the code coverage

All of them are available in the `ledger-app-builder` Docker images.
`BOLOS_SDK` must point to the SDK, as it does in these images.

## Layout

| Path | Content |
| --- | --- |
| `CMakeLists.txt` | Test declarations, one `ledger_unit_tests_add_test()` per test executable, included from the root `CMakeLists.txt` |
| `test_<name>.c` | Test executable `test_<name>` |
| `fakes/` | Hand-written replacements of SDK functions (`io_exchange`, `nvm_write`, `assert_exit`) and of the generated `glyphs.h` |

Prefer the real SDK headers and CMock mocks (`MOCK_HEADERS`) to new fakes.
A fake is worth it when the test needs a stateful behaviour, like the APDU exchange in `fakes/fake_io.c`.

`LEDGER_ASSERT` failures make the test fail, as they reset the device.
Use `TEST_ASSERT_LEDGER_ASSERT(statement)` from `fakes/fake_assert.h` to check that a statement does trigger one.

## Build and run

From the app root folder:

```shell
cmake --preset unit-tests
cmake --build --preset unit-tests
ctest --preset unit-tests --output-on-failure
```

A single test executable can also be run directly, for example `build/unit-tests/tests/unit/test_io`.

The test executables are built with AddressSanitizer and UndefinedBehaviorSanitizer:
an invalid memory access or an undefined behaviour aborts the test with its call stack.
Configure with `-DLEDGER_UT_SANITIZERS=OFF` to build without them.

## Code coverage

After running the tests:

```shell
cmake --build --preset unit-tests --target generate_coverage
```

It outputs `build/unit-tests/coverage.info`, `build/unit-tests/coverage.xml`,
and an HTML report in `build/unit-tests/coverage/index.html`.
