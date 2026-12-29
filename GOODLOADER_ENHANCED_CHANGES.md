# GoodLoader Enhanced — source changes

This is an incremental hardening pass on the supplied GoodLoader source. It preserves the existing project structure and loader architecture.

## Implemented in this pass

### PE optional-header validation (`port/pe/image.cpp`)
- Checks that the declared PE32+ optional header is large enough for its fixed fields.
- Checks that the declared data-directory count fits inside the optional header.
- Checks section-table bounds before using section headers.
- Rejects zero-sized images, undersized header regions, and entry points outside the mapped image.

### TLS callback validation (`port/pe/image.cpp`, `port/pe/image.h`, `port/pe/loader.cpp`)
- Validates that a non-null TLS callback-array pointer is inside the mapped image.
- Searches only the remaining mapped image for the required null terminator.
- Rejects callback addresses outside the mapped image.
- Stores the validated callback count in `Image`.
- Calls only the validated number of callbacks instead of walking an unbounded pointer until a null happens to appear.

### Exception-function table validation (`port/pe/image.cpp`)
- Rejects an exception table that is outside the mapped image or has a size that is not a whole number of `FunctionRow` entries.
- Checks each function range and verifies that the table is ordered by begin and end address.

### Regression test
- Adds `tests/pe_hardening_test.cpp`.
- Covers a valid TLS callback array, an unterminated callback array, and an inconsistent optional-header directory count.
- Registers the test in `tests/run.sh`.

## Validation performed

The new PE hardening test was compiled and run successfully with:
- GCC (`-Wall -Wextra -Werror`)
- Clang (`-Wall -Wextra -Werror`)
- GCC UndefinedBehaviorSanitizer (`-fsanitize=undefined -fno-sanitize-recover=all`)

The complete PS5 payload was not built in this environment. The repository's top-level build requires its pinned PS5 SDK/toolchain and dependencies. The full existing test suite was not run.

## Not yet implemented

This is not a claim that every proposed GoodLoader improvement is complete. The following remain separate development tasks:
- Transactional rollback across module/thread registration and `DllMain` failure.
- Dependency graph reporting and cycle diagnostics.
- A precomputed DLL catalogue/cache.
- Richer per-mod crash reports.
- Broader PC-to-PS5 mapping validation and coverage reports.
- Additional Windows API compatibility work.

These should be developed and tested in separate, reviewable changes to avoid destabilising working mods.
