// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Never executed. Final-link audit must identify both forbidden call sites.
extern "C" int socket(int, int, int);
extern "C" int system(const char*);
int main(int argc, char**) {
    if (argc == 88) return system("false");
    return socket(2, 2, 17);
}
