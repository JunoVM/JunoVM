/*
 * Copyright 2026, Dario Casalinuovo. All rights reserved.
 *
 * Linked into the ASan build only. A juno started inside a cell does not see
 * the suite's ASAN_OPTIONS, and LeakSanitizer cannot stop the world there.
 */
const char *__asan_default_options(void) { return "detect_leaks=0"; }
