// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

// Package copies only: replace directory prefixes in recognized CodeView path
// fields without removing debug sections, moving bytes or rewriting symbols.
// Every other byte, including code/data/relocations, remains identical.
public static class WgcCoffPackage
{
    public sealed class Span { public int Start, Length; }
    static void Need(bool condition, string message) {
        if (!condition) throw new InvalidOperationException("WGC_PACKAGE: " + message);
    }
    static ushort U16(byte[] b, int p) { return BitConverter.ToUInt16(b, p); }
    static uint U32(byte[] b, int p) { return BitConverter.ToUInt32(b, p); }
    static int Number(uint n) { Need(n <= int.MaxValue, "oversized field"); return (int)n; }
    static bool Equal(byte a, byte b) {
        if (a == '/' || a == '\\') return b == '/' || b == '\\';
        return a == b || (a >= 'A' && a <= 'Z' ? a + 32 : a) == (b >= 'A' && b <= 'Z' ? b + 32 : b);
    }
    static byte[][] Roots(string[] roots) {
        Need(roots != null && roots.Length > 0, "producer roots required");
        return roots.Select(root => {
            string text = root.TrimEnd('/', '\\');
            Need(text.Length >= 4 && text.All(c => c >= 32 && c < 127), "ASCII absolute producer root required");
            Need((text.Length > 2 && text[1] == ':' && (text[2] == '/' || text[2] == '\\')) || text[0] == '/',
                "absolute producer root required");
            return Encoding.ASCII.GetBytes(text);
        }).OrderByDescending(b => b.Length).ToArray();
    }
    static bool Matches(byte[] bytes, int start, int end, byte[] root) {
        if (root.Length > end - start) return false;
        for (int i = 0; i < root.Length; ++i) if (!Equal(bytes[start + i], root[i])) return false;
        return start + root.Length == end || bytes[start + root.Length] == '/' || bytes[start + root.Length] == '\\';
    }
    static void Strings(byte[] bytes, int start, int end, byte[][] roots, List<Span> spans) {
        Need(start <= end && end <= bytes.Length, "invalid path field range");
        while (start < end) {
            int zero = Array.IndexOf(bytes, (byte)0, start, end - start);
            Need(zero >= 0, "unterminated CodeView path field");
            foreach (byte[] root in roots) if (Matches(bytes, start, zero, root)) {
                spans.Add(new Span { Start = start, Length = root.Length }); break;
            }
            start = zero + 1;
        }
    }
    static void Field(byte[] bytes, int start, int end, byte[][] roots, List<Span> spans) {
        Need(start < end && end <= bytes.Length, "invalid CodeView path field");
        int zero = Array.IndexOf(bytes, (byte)0, start, end - start);
        Need(zero >= 0, "unterminated CodeView path field");
        foreach (byte[] root in roots) if (Matches(bytes, start, zero, root)) {
            spans.Add(new Span { Start = start, Length = root.Length }); break;
        }
    }
    public static Span[] Allowed(byte[] bytes, string[] producerRoots) {
        byte[][] roots = Roots(producerRoots);
        Need(bytes.Length >= 20, "short COFF object");
        bool big = U16(bytes, 0) == 0 && U16(bytes, 2) == 0xffff;
        Need(!big || bytes.Length >= 56, "short bigobj");
        int header = big ? 56 : 20;
        int sections = big ? Number(U32(bytes, 44)) : U16(bytes, 2);
        int symbols = Number(U32(bytes, big ? 48 : 8));
        Need((big ? U16(bytes, 6) : U16(bytes, 0)) == 0x8664 && sections > 0 &&
            header + (long)sections * 40 <= symbols && symbols <= bytes.Length, "invalid x64 section table");
        var spans = new List<Span>();
        var debugRanges = new List<Span>();
        for (int i = 0; i < sections; ++i) {
            int section = header + i * 40;
            string name = Encoding.ASCII.GetString(bytes, section, 8).TrimEnd('\0');
            if (name != ".debug$S" && name != ".debug$T") continue;
            int length = Number(U32(bytes, section + 16)), start = Number(U32(bytes, section + 20));
            Need(start >= header + sections * 40 && length >= 4 && start + (long)length <= symbols,
                "invalid debug section range");
            int end = start + length;
            for (int other = 0; other < sections; ++other) {
                if (other == i) continue;
                int table = header + other * 40;
                int at = Number(U32(bytes, table + 20)), size = Number(U32(bytes, table + 16));
                Need(at == 0 || size == 0 || end <= at || start >= at + (long)size,
                    "debug section overlaps another section");
                int relocations = Number(U32(bytes, table + 24)), count = U16(bytes, table + 32);
                Need(count == 0 || end <= relocations || start >= relocations + (long)count * 10,
                    "debug section overlaps relocation data");
            }
            Need(debugRanges.All(s => end <= s.Start || start >= s.Start + s.Length), "overlapping debug sections");
            debugRanges.Add(new Span { Start = start, Length = length });
            Need(U32(bytes, start) == 4, "unsupported CodeView signature");
            int p = start + 4;
            if (name == ".debug$S") {
                while (p < end) {
                    Need(p + 8 <= end, "truncated CodeView subsection");
                    uint kind = U32(bytes, p);
                    int count = Number(U32(bytes, p + 4)), payload = p + 8;
                    Need(payload + (long)count <= end, "invalid CodeView subsection length");
                    int limit = payload + count;
                    if (kind == 0xf3) Strings(bytes, payload, limit, roots, spans);
                    if (kind == 0xf1) {
                        for (int record = payload; record < limit; ) {
                            Need(record + 4 <= limit, "truncated CodeView symbol");
                            int next = record + U16(bytes, record) + 2;
                            Need(next >= record + 4 && next <= limit, "invalid CodeView symbol length");
                            uint symbol = U16(bytes, record + 2);
                            if (symbol == 0x1101) Field(bytes, record + 8, next, roots, spans); // S_OBJNAME
                            if (symbol == 0x113d) Strings(bytes, record + 5, next, roots, spans); // S_ENVBLOCK
                            record = next;
                        }
                    }
                    p = start + ((limit - start + 3) & ~3);
                    Need(p <= end, "invalid CodeView subsection padding");
                }
            } else {
                while (p < end) {
                    Need(p + 4 <= end, "truncated CodeView type");
                    int next = p + U16(bytes, p) + 2;
                    Need(next >= p + 4 && next <= end, "invalid CodeView type length");
                    if (U16(bytes, p + 2) == 0x1515) Field(bytes, p + 24, next, roots, spans); // LF_TYPESERVER2
                    p = next;
                }
            }
        }
        return spans.ToArray();
    }
    static byte Replacement(int offset) { return (byte)(offset == 0 ? 'W' : offset == 1 ? ':' : offset == 2 ? '\\' : '_'); }
    public static byte[] Map(byte[] original, string[] roots) {
        byte[] result = (byte[])original.Clone();
        foreach (Span span in Allowed(original, roots))
            for (int i = 0; i < span.Length; ++i) result[span.Start + i] = Replacement(i);
        NoProducerPaths(result, roots);
        return result;
    }
    public static int Audit(byte[] original, byte[] candidate, string[] roots) {
        Need(original.Length == candidate.Length, "object size changed");
        var allowed = new Dictionary<int, byte>();
        foreach (Span span in Allowed(original, roots)) for (int i = 0; i < span.Length; ++i)
            allowed.Add(span.Start + i, Replacement(i));
        int changed = 0;
        // Independently inspect every byte: only an approved path-prefix byte
        // may differ, and every approved prefix must equal the virtual root.
        for (int i = 0; i < original.Length; ++i) {
            byte expected;
            if (!allowed.TryGetValue(i, out expected)) expected = original[i];
            Need(candidate[i] == expected, "byte outside approved path substitution changed");
            if (candidate[i] != original[i]) ++changed;
        }
        NoProducerPaths(candidate, roots);
        return changed;
    }
    public static void NoProducerPaths(byte[] bytes, string[] producerRoots) {
        foreach (byte[] root in Roots(producerRoots)) {
            for (int p = 0; p <= bytes.Length - root.Length; ++p) {
                if (!Equal(bytes[p], root[0])) continue;
                bool match = true;
                for (int j = 1; j < root.Length; ++j) if (!Equal(bytes[p + j], root[j])) { match = false; break; }
                Need(!match, "unhandled producer path remains");
            }
            // Compiler path records are UTF-8/ASCII, but reject unhandled
            // UTF-16 copies too instead of replacing an unknown binary field.
            byte[] wide = Encoding.Unicode.GetBytes(Encoding.ASCII.GetString(root));
            for (int p = 0; p <= bytes.Length - wide.Length; ++p) {
                bool match = true;
                for (int j = 0; j < root.Length; ++j)
                    if (bytes[p + 2*j + 1] != 0 || !Equal(bytes[p + 2*j], root[j])) { match = false; break; }
                Need(!match, "unhandled wide producer path remains");
            }
        }
    }
    public static void NoPersonalPaths(byte[] bytes, string[] additionalRoots) {
        // Independent of the configured project/build roots: another user's
        // profile or a system temp directory is still a producer-path leak.
        const string pattern = @"[a-z]:[\\/](?:Users[\\/]|Documents and Settings[\\/]|Windows[\\/]Temp[\\/])";
        var options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        Need(!Regex.IsMatch(Encoding.ASCII.GetString(bytes), pattern, options), "personal or system temporary path remains");
        for (int alignment = 0; alignment < 2; ++alignment) {
            int count = (bytes.Length - alignment) & ~1;
            if (count > 0) Need(!Regex.IsMatch(Encoding.Unicode.GetString(bytes, alignment, count), pattern, options),
                "wide personal or system temporary path remains");
        }
        if (additionalRoots != null && additionalRoots.Length > 0) NoProducerPaths(bytes, additionalRoots);
    }
}
