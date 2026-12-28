// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Never run: the linked audit must reject TLS-owned networking constructors.
extern "C" void* BIO_new_connect(const char*);
int main() { return BIO_new_connect("127.0.0.1:9") == nullptr; }
