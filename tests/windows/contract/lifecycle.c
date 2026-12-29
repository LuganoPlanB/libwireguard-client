// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "wireguard_client.h"
wgc_error contract_c_open(const wgc_config* config, wgc_tunnel** out) { return wgc_open(config, out); }
wgc_error contract_c_status(wgc_tunnel* tunnel, wgc_tunnel_status* out) { return wgc_status(tunnel, out); }
