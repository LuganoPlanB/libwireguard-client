// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <string>
/* Compiled only by the negative test, deliberately with /MD[d]. MSVC's C++
 * headers emit a RuntimeLibrary mismatch against the ordinary static caller. */
int probe_wrong_crt() { return 0; }
