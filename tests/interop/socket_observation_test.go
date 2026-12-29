// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build sdkinterop

package main

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
)

type nativeSocket struct {
	PID                                int
	Socket, Status                     uint64
	Generation, Family, Type, Protocol int
	Address                            string
	Port                               int
	Connected, Closed                  bool
}
type nativeSocketReport struct {
	Sockets, FailedCreates, Connections []nativeSocket
	ResolverActivity                    int
	Gap                                 string
}
type nativeRow struct {
	fields map[string]string
	time   int64
}

// This validates returned create/connect/close observations and the
// provider's per-thread begin/end pairs. It intentionally cannot certify
// absence of sendto/WSASendTo overrides: that provider does not expose sends.
func nativeSockets(lines []string) (nativeSocketReport, error) {
	result := nativeSocketReport{Gap: "Socket provider observes create/connect/close; bind events remain metadata only. It does not expose per-send destination overrides or all kernel attempts/packets. Caller resolver positive coverage remains unverified."}
	var rows []nativeRow
	created, retired, filters, footers, counts := map[int]int64{}, map[int]int64{}, map[int]int{}, map[int]int{}, map[int]int{}
	footerCounts := map[int]int{}
	for _, line := range lines {
		kind, f, err := ownedFields(line)
		if err != nil {
			return result, err
		}
		pid, _ := strconv.Atoi(f["pid"])
		switch kind {
		case "ETW_LIFETIME":
			q, err := strconv.ParseInt(f["qpc"], 10, 64)
			if err != nil || pid <= 0 || q <= 0 {
				return result, fmt.Errorf("native lifecycle clock")
			}
			if f["phase"] == "create" {
				if created[pid] != 0 {
					return result, fmt.Errorf("duplicate native create")
				}
				created[pid] = q
			} else if f["phase"] == "retired" {
				if retired[pid] != 0 {
					return result, fmt.Errorf("duplicate native retirement")
				}
				retired[pid] = q
			} else {
				return result, fmt.Errorf("unknown native lifetime")
			}
		case "ETW_FILTER":
			target, err := strconv.Atoi(f["pids"])
			if err != nil || target <= 0 || f["count"] != "1" || f["before-continue"] != "1" {
				return result, fmt.Errorf("scope filter")
			}
			filters[target]++
		case "ETW_END":
			if pid <= 0 || f["lost"] != "0" || f["stopped"] != "1" || f["drained"] != "1" || f["filter_updates"] != "1" {
				return result, fmt.Errorf("native loss/drain coverage")
			}
			footers[pid]++
			footerCounts[pid], err = strconv.Atoi(f["events"])
			if err != nil {
				return result, err
			}
		case "ETW_EVENT":
			q, err := strconv.ParseInt(f["qpc"], 10, 64)
			if err != nil || pid <= 0 || q <= 0 {
				return result, fmt.Errorf("native event clock")
			}
			rows = append(rows, nativeRow{f, q})
			counts[pid]++
		case "ETW_BEGIN", "ETW_STAGE":
		default:
			return result, fmt.Errorf("unknown native row")
		}
	}
	if len(created) == 0 || len(created) != len(retired) || len(created) != len(footers) || len(created) != len(filters) {
		return result, fmt.Errorf("native process/session coverage")
	}
	for pid, start := range created {
		if retired[pid] <= start || filters[pid] != 1 || footers[pid] != 1 || counts[pid] != footerCounts[pid] {
			return result, fmt.Errorf("native lifetime/session/count mismatch")
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].time < rows[j].time })
	active := map[string]int{}
	generations := map[string]int{}
	pairs := map[string][]int{}
	for _, row := range rows {
		f := row.fields
		pid, _ := strconv.Atoi(f["pid"])
		if created[pid] == 0 || row.time < created[pid] || row.time > retired[pid] {
			return result, fmt.Errorf("event outside owned lifetime")
		}
		if f["kind"] == "resolver_activity" {
			result.ResolverActivity++
		}
		if f["provider"] != "sockets" {
			continue
		}
		id, err := strconv.Atoi(f["id"])
		if err != nil || id < 1 || id > 16 || f["version"] != "0" || f["tid"] == "" {
			return result, fmt.Errorf("socket schema/version drift")
		}
		thread := fmt.Sprintf("%d/%s", pid, f["tid"])
		if id%2 == 1 {
			pairs[thread] = append(pairs[thread], id)
		} else {
			stack := pairs[thread]
			if len(stack) == 0 || stack[len(stack)-1] != id-1 {
				return result, fmt.Errorf("missing/misordered native API pair")
			}
			pairs[thread] = stack[:len(stack)-1]
		}
		if f["kind"] == "metadata" {
			continue
		}
		socket, err := strconv.ParseUint(f["socket"], 10, 64)
		if err != nil {
			return result, fmt.Errorf("native socket identity")
		}
		status, err := strconv.ParseUint(f["status"], 10, 64)
		if err != nil {
			return result, fmt.Errorf("native socket status")
		}
		key := fmt.Sprintf("%d/%d", pid, socket)
		family, _ := strconv.Atoi(f["family"])
		port, _ := strconv.Atoi(f["port"])
		switch f["kind"] {
		case "create":
			typeValue, _ := strconv.Atoi(f["type"])
			protocol, _ := strconv.Atoi(f["protocol"])
			if status != 0 {
				result.FailedCreates = append(result.FailedCreates, nativeSocket{PID: pid, Socket: socket, Family: family, Type: typeValue, Protocol: protocol})
				continue
			}
			if _, exists := active[key]; exists {
				return result, fmt.Errorf("socket generation overlaps")
			}
			generations[key]++
			active[key] = len(result.Sockets)
			result.Sockets = append(result.Sockets, nativeSocket{PID: pid, Socket: socket, Generation: generations[key], Family: family, Type: typeValue, Protocol: protocol})
		case "connect":
			index, exists := active[key]
			if !exists {
				return result, fmt.Errorf("socket operation missing create")
			}
			address := net.ParseIP(f["address"])
			if address == nil || (family != 4 && family != 6) || (address.To4() != nil) != (family == 4) || port < 0 || port > 65535 {
				return result, fmt.Errorf("native endpoint decode")
			}
			if result.Sockets[index].Family != family {
				return result, fmt.Errorf("native socket family changed")
			}
			attempt := result.Sockets[index]
			attempt.Address = f["address"]
			attempt.Port = port
			attempt.Connected = status == 0
			attempt.Status = status
			result.Connections = append(result.Connections, attempt)
			// Attempted off-peer connects matter even if the native call fails.
			result.Sockets[index].Address = f["address"]
			result.Sockets[index].Port = port
			result.Sockets[index].Connected = status == 0
		case "close":
			index, exists := active[key]
			if !exists || status != 0 {
				return result, fmt.Errorf("missing/failed socket retirement")
			}
			result.Sockets[index].Closed = true
			delete(active, key)
		default:
			return result, fmt.Errorf("unknown decoded socket event")
		}
	}
	for _, stack := range pairs {
		if len(stack) != 0 {
			return result, fmt.Errorf("unfinished native API pair")
		}
	}
	if len(active) != 0 {
		return result, fmt.Errorf("native socket still live after process retirement")
	}
	return result, nil
}
func exactFixturePeer(text string, family int) bool {
	address, err := netip.ParseAddr(text)
	if err != nil {
		return false
	}
	switch family {
	case 4:
		return address == netip.AddrFrom4([4]byte{127, 0, 0, 1})
	case 6:
		return address == netip.MustParseAddr("::1")
	default:
		return false
	}
}
func nativeAddressMutation(value nativeSocketReport, address string) nativeSocketReport {
	value.Sockets = append([]nativeSocket(nil), value.Sockets...)
	value.Connections = append([]nativeSocket(nil), value.Connections...)
	for i := range value.Sockets {
		value.Sockets[i].Address = address
	}
	for i := range value.Connections {
		value.Connections[i].Address = address
	}
	return value
}
func offPeerLoopbackAddresses(family int) []string {
	if family == 4 {
		return []string{"127.0.0.2", "::1"}
	}
	return []string{"127.0.0.2", "127.0.0.1"}
}
func nativeControl(value nativeSocketReport, mode string, family, port int) error {
	if len(value.Sockets) != 1 || len(value.Connections) != 1 || len(value.FailedCreates) != 0 {
		return fmt.Errorf("control native socket/connect count")
	}
	socket, connect := value.Sockets[0], value.Connections[0]
	typeValue := 2
	if mode == "tcp" || mode == "refused" {
		typeValue = 1
	}
	if socket.Family != family || socket.Type != typeValue || !socket.Closed || !exactFixturePeer(socket.Address, family) || !exactFixturePeer(connect.Address, family) || connect.Port != port {
		return fmt.Errorf("independent native control tuple/type mismatch")
	}
	if mode == "refused" {
		if connect.Connected || connect.Status != 10061 {
			return fmt.Errorf("native refused error mismatch")
		}
	} else if !connect.Connected || connect.Status != 0 {
		return fmt.Errorf("native control connect failed")
	}
	return nil
}
func onlyPeerUDP(value nativeSocketReport, family, port int) error {
	if value.ResolverActivity != 0 {
		return fmt.Errorf("native resolver activity")
	}
	if len(value.Sockets) != 1 || len(value.FailedCreates) != 0 || len(value.Connections) != 1 {
		return fmt.Errorf("expected exactly one outer socket and connection attempt")
	}
	for _, socket := range value.Sockets {
		if socket.Family != family || socket.Type != 2 || (socket.Protocol != 0 && socket.Protocol != 17) || !socket.Connected || !socket.Closed || !exactFixturePeer(socket.Address, family) || socket.Port != port {
			return fmt.Errorf("off-policy outer socket/connect")
		}
		connection := value.Connections[0]
		if connection.PID != socket.PID || connection.Socket != socket.Socket || connection.Generation != socket.Generation || connection.Family != family || connection.Address != socket.Address || connection.Port != port || !connection.Connected || connection.Status != 0 {
			return fmt.Errorf("native connection history mismatch")
		}
	}
	return nil
}
