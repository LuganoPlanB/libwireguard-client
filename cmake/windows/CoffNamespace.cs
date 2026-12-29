// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

// Deliberately limited to native x64 COFF. No linking, code generation, section
// rewriting or index renumbering occurs here. The auditor reconstructs the only
// permitted transformation from the original objects, then compares every byte.
public static class WgcCoffNamespace
{
    public const string Prefix = "wgc_private_";
    public sealed class Symbol
    {
        public int Offset, Index, Section;
        public uint Value;
        public byte Storage;
        public string Name;
        public bool Definition { get { return Storage == 2 && (Section > 0 || (Section == 0 && Value != 0)); } }
        public bool External { get { return Storage == 2 || Storage == 105; } }
    }
    public sealed class ObjectFile
    {
        public byte[] Bytes;
        public int Strings, SymbolSize;
        public List<Symbol> Symbols = new List<Symbol>();
        public HashSet<string> CompilerDefinitions = new HashSet<string>(StringComparer.Ordinal);
        public ObjectFile(byte[] bytes)
        {
            Bytes = bytes;
            Need(bytes.Length >= 20, "short COFF header");
            bool big = U16(bytes, 0) == 0 && U16(bytes, 2) == 0xffff;
            int header, sections, symbols, start;
            if (big)
            {
                Need(bytes.Length >= 56 && U16(bytes, 4) == 2 && U16(bytes, 6) == 0x8664,
                    "unsupported bigobj/import/LTCG object");
                byte[] uuid = { 0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8 };
                Need(bytes.Skip(12).Take(16).SequenceEqual(uuid), "unsupported bigobj class");
                Need(U32(bytes, 28) == 0 && U32(bytes, 32) == 0 && U32(bytes, 36) == 0 && U32(bytes, 40) == 0,
                    "unsupported bigobj metadata");
                header = 56; sections = Int(U32(bytes, 44)); start = Int(U32(bytes, 48)); symbols = Int(U32(bytes, 52)); SymbolSize = 20;
            }
            else
            {
                // The pinned MSVC assembler's amd64 cpuid member sets 0x100.
                // Machine, rather than that legacy word-size flag, selects ABI.
                Need(U16(bytes, 0) == 0x8664 && U16(bytes, 16) == 0 && (U16(bytes, 18) & ~0x100) == 0,
                    "expected ordinary x64 COFF object, no optional header/flags");
                header = 20; sections = U16(bytes, 2); start = Int(U32(bytes, 8)); symbols = Int(U32(bytes, 12)); SymbolSize = 18;
            }
            Need(sections > 0 && symbols > 0 && start >= header + (long)sections * 40,
                "invalid COFF section/symbol layout");
            long end = start + (long)symbols * SymbolSize;
            Need(end + 4 <= bytes.Length, "truncated COFF symbols");
            Strings = (int)end;
            int stringSize = Int(U32(bytes, Strings));
            // MSVC's resource member uses a zero-length empty string table.
            if (stringSize == 0 && Strings + 4 == bytes.Length) stringSize = 4;
            Need(stringSize >= 4 && Strings + (long)stringSize == bytes.Length,
                "unsupported trailing bytes or invalid string table");
            var compilerFallbacks = new Dictionary<string, string>(StringComparer.Ordinal) {
                { "__isa_available_default", "/alternatename:__isa_available=__isa_available_default" },
                { "_Avx2WmemEnabledWeakValue", "/alternatename:_Avx2WmemEnabled=_Avx2WmemEnabledWeakValue" }
            };
            var observedFallbacks = new HashSet<string>(StringComparer.Ordinal);
            for (int section = 0; section < sections; ++section)
            {
                int p = header + section * 40;
                string name = ShortName(bytes, p);
                if (name.StartsWith("/", StringComparison.Ordinal))
                {
                    int offset;
                    Need(int.TryParse(name.Substring(1), out offset), "unsupported long section name");
                    name = StringAt(bytes, Strings, stringSize, offset);
                }
                int size = Int(U32(bytes, p + 16)), data = Int(U32(bytes, p + 20));
                Need(data == 0 || (data >= header + (long)sections * 40 && data + (long)size <= start), "invalid COFF section data");
                int reloc = Int(U32(bytes, p + 24)), count = U16(bytes, p + 32);
                if (count != 0)
                {
                    Need(reloc > 0 && reloc + (long)count * 10 <= start, "invalid relocation table");
                    // Overflow relocation tables need a different first-record contract.
                    Need((U32(bytes, p + 36) & 0x01000000) == 0, "unsupported relocation overflow");
                    for (int i = 0; i < count; ++i)
                        Need(U32(bytes, reloc + i * 10 + 4) < symbols, "invalid relocation symbol index");
                }
                if (name == ".drectve")
                {
                    string directives = Encoding.ASCII.GetString(bytes, data, size);
                    // Only these exact MSVC CRT/STL fallback tokens are shared
                    // compiler metadata. Their zero selectany definitions are
                    // verified below; every other symbol-bearing token fails.
                    foreach (var fallback in compilerFallbacks)
                    {
                        string token = @"(?<!\S)" + Regex.Escape(fallback.Value) + @"(?=\s|$)";
                        if (Regex.IsMatch(directives, token)) observedFallbacks.Add(fallback.Key);
                        directives = Regex.Replace(directives, token, "");
                    }
                    Need(!Regex.IsMatch(directives, @"[/\-](alternatename|include|export|entry|merge):", RegexOptions.IgnoreCase),
                        "symbol-bearing linker directive requires explicit support");
                }
            }
            for (int i = 0; i < symbols; )
            {
                int p = start + i * SymbolSize;
                string name = U32(bytes, p) == 0 ? StringAt(bytes, Strings, stringSize, Int(U32(bytes, p + 4))) : ShortName(bytes, p);
                int section = big ? BitConverter.ToInt32(bytes, p + 12) : BitConverter.ToInt16(bytes, p + 12);
                int storage = p + (big ? 18 : 16);
                int aux = bytes[storage + 1];
                Need(i + aux < symbols && section <= sections, "invalid COFF symbol/auxiliary record");
                Symbols.Add(new Symbol { Offset = p, Index = i, Section = section, Value = U32(bytes, p + 8), Storage = bytes[storage], Name = name });
                i += 1 + aux;
            }
            foreach (Symbol symbol in Symbols.Where(s => s.Definition))
            {
                if (!compilerFallbacks.ContainsKey(symbol.Name)) continue;
                Need(symbol.Section > 0, "compiler fallback must have a section definition");
                int p = header + (symbol.Section - 1) * 40;
                int size = Int(U32(bytes, p + 16)), data = Int(U32(bytes, p + 20));
                Symbol sectionSymbol = Symbols.FirstOrDefault(s => s.Section == symbol.Section && s.Storage == 3 &&
                    bytes[s.Offset + SymbolSize - 1] == 1);
                Need(symbol.Value == 0 && (U32(bytes, p + 36) & 0x1000) != 0 && sectionSymbol != null &&
                    bytes[sectionSymbol.Offset + SymbolSize + 14] == 2 && U16(bytes, p + 32) == 0,
                    "unexpected compiler COMDAT metadata: " + symbol.Name);
                Need(observedFallbacks.Contains(symbol.Name) && ShortName(bytes, p) == ".bss" && size == 4 && data == 0,
                    "unexpected MSVC fallback definition: " + symbol.Name);
                if (symbol.Name == "_Avx2WmemEnabledWeakValue")
                    Need(U32(bytes, p + 36) == 0xc0301080 && U32(bytes, p + 24) == 0,
                        "unexpected MSVC STL fallback section metadata");
                CompilerDefinitions.Add(symbol.Name);
            }
            foreach (string fallback in observedFallbacks)
                Need(CompilerDefinitions.Contains(fallback) && Symbols.Count(s => s.Definition && s.Name == fallback) == 1,
                    "missing/duplicate MSVC fallback definition: " + fallback);
        }
        public byte[] Rename(SortedSet<string> names)
        {
            byte[] copy = (byte[])Bytes.Clone();
            using (MemoryStream extra = new MemoryStream())
            {
                foreach (Symbol symbol in Symbols)
                {
                    if (!symbol.External || !names.Contains(symbol.Name)) continue;
                    int offset = checked(Bytes.Length - Strings + (int)extra.Length);
                    Array.Clear(copy, symbol.Offset, 8);
                    Put32(copy, symbol.Offset + 4, (uint)offset);
                    byte[] name = Encoding.ASCII.GetBytes(Prefix + symbol.Name + "\0");
                    extra.Write(name, 0, name.Length);
                }
                if (extra.Length != 0)
                    Put32(copy, Strings, checked((uint)(Bytes.Length - Strings + extra.Length)));
                return copy.Concat(extra.ToArray()).ToArray();
            }
        }
    }
    public sealed class Member
    {
        public string Input, Name, Output, OriginalSha256, Sha256;
        public int Definitions, References, Symbols, CompilerMetadata;
        internal ObjectFile Object;
    }
    public static void Need(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException("WGC_COFF: " + message);
    }
    static int Int(uint n) { Need(n <= int.MaxValue, "oversize COFF field"); return (int)n; }
    static ushort U16(byte[] b, int p) { return BitConverter.ToUInt16(b, p); }
    static uint U32(byte[] b, int p) { return BitConverter.ToUInt32(b, p); }
    static void Put32(byte[] b, int p, uint n) { Array.Copy(BitConverter.GetBytes(n), 0, b, p, 4); }
    static string ShortName(byte[] b, int p)
    {
        int n = 0; while (n < 8 && b[p + n] != 0) ++n;
        return Encoding.ASCII.GetString(b, p, n);
    }
    static string StringAt(byte[] b, int start, int size, int offset)
    {
        Need(offset >= 4 && offset < size, "invalid COFF string offset");
        int end = start + offset;
        while (end < start + size && b[end] != 0) ++end;
        Need(end < start + size, "unterminated COFF string");
        return Encoding.ASCII.GetString(b, start + offset, end - start - offset);
    }
    public static string Hash(byte[] bytes)
    {
        using (SHA256 h = SHA256.Create()) return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
    }
    public static List<Member> ReadInputs(string[] inputs)
    {
        Need(BitConverter.IsLittleEndian, "little-endian host required");
        var result = new List<Member>();
        for (int group = 0; group < inputs.Length; ++group)
        {
            string input = Path.GetFullPath(inputs[group]);
            byte[] bytes = File.ReadAllBytes(input);
            if (bytes.Length < 8 || Encoding.ASCII.GetString(bytes, 0, 8) != "!<arch>\n")
            {
                Add(result, bytes, input, Path.GetFileName(input), group, 0); continue;
            }
            byte[] longNames = null;
            int member = 0;
            for (int p = 8; p < bytes.Length; )
            {
                Need(p + 60 <= bytes.Length && bytes[p + 58] == 0x60 && bytes[p + 59] == 10, "invalid archive header");
                string name = Encoding.ASCII.GetString(bytes, p, 16).TrimEnd();
                int size;
                Need(int.TryParse(Encoding.ASCII.GetString(bytes, p + 48, 10).Trim(), out size) && size >= 0 && p + 60L + size <= bytes.Length,
                    "invalid archive member length");
                byte[] data = bytes.Skip(p + 60).Take(size).ToArray();
                if (name == "//") longNames = data;
                else if (name != "/")
                {
                    if (name.StartsWith("/", StringComparison.Ordinal))
                    {
                        int offset;
                        Need(longNames != null && int.TryParse(name.Substring(1), out offset), "invalid archive long name");
                        offset = int.Parse(name.Substring(1));
                        Need(offset >= 0 && offset < longNames.Length, "invalid archive name offset");
                        int end = offset;
                        while (end < longNames.Length && longNames[end] != 0 && longNames[end] != 10) ++end;
                        Need(end < longNames.Length, "unterminated archive name");
                        name = Encoding.ASCII.GetString(longNames, offset, end - offset).TrimEnd('/');
                    }
                    else name = name.TrimEnd('/');
                    Add(result, data, input, name, group, member++);
                }
                p = checked(p + 60 + size + (size & 1));
                Need(p <= bytes.Length, "missing archive padding");
            }
            Need(member > 0, "empty archive");
        }
        Need(result.Count > 0, "empty object set");
        return result;
    }
    public static int DefinitionCount(string[] inputs, string name)
    {
        return ReadInputs(inputs).Sum(m => m.Object.Symbols.Count(s => s.Definition && s.Name == name));
    }
    // Packaging copies reuse the validated reader; producer inputs stay intact.
    public static string[] ExtractInputs(string[] inputs, string directory)
    {
        Directory.CreateDirectory(directory);
        return ReadInputs(inputs).Select(m => {
            string path = Path.Combine(directory, m.Output);
            File.WriteAllBytes(path, m.Object.Bytes);
            return path;
        }).ToArray();
    }
    public static string[] DefinitionNames(string[] inputs)
    {
        return ReadInputs(inputs).SelectMany(m => m.Object.Symbols).Where(s => s.Definition)
            .Select(s => s.Name).Distinct(StringComparer.Ordinal).OrderBy(n => n, StringComparer.Ordinal).ToArray();
    }
    static void Add(List<Member> result, byte[] bytes, string input, string name, int group, int index)
    {
        ObjectFile obj;
        try { obj = new ObjectFile(bytes); }
        catch (Exception e) { throw new InvalidDataException(input + "(" + name + "): " + e.Message, e); }
        result.Add(new Member { Input = input, Name = name, Output = String.Format("g{0:D2}_m{1:D4}.obj", group, index),
            OriginalSha256 = Hash(bytes), Object = obj, Symbols = obj.Symbols.Count });
    }
    public static SortedSet<string> Names(List<Member> members)
    {
        // sys_now is the one upstream hook supplied by a first-party consumer.
        // Seed it without treating the C++ clock's other definitions as vendor
        // symbols. Existing C-only probes may still supply it among vendors.
        var names = new SortedSet<string>(StringComparer.Ordinal) { "sys_now" };
        foreach (var m in members)
            foreach (var s in m.Object.Symbols.Where(s => s.Definition && !m.Object.CompilerDefinitions.Contains(s.Name)))
            {
                // Decorated compiler constants/string COMDATs and CRT inline
                // wrappers are ordinary COFF labels too. Their original header
                // declarations are never changed by preprocessor macros.
                Need(Regex.IsMatch(s.Name, @"^[!-~]+$") && !s.Name.StartsWith(Prefix, StringComparison.Ordinal),
                    "unsupported/reserved vendor definition: " + s.Name);
                names.Add(s.Name);
            }
        return names;
    }
    public static string Map(SortedSet<string> names) { return String.Join("", names.Select(n => n + " " + Prefix + n + "\n")); }
    public static Member[] Build(string[] inputs, string directory)
    {
        Need(!Directory.Exists(directory), "output directory must be new");
        var members = ReadInputs(inputs); var names = Names(members);
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "symbols.map"), Map(names), new UTF8Encoding(false));
        foreach (var m in members)
            File.WriteAllBytes(Path.Combine(directory, m.Output), m.Object.Rename(names));
        return Audit(inputs, directory);
    }
    public static Member[] Audit(string[] inputs, string directory)
    {
        var members = ReadInputs(inputs); var names = Names(members);
        Need(File.ReadAllText(Path.Combine(directory, "symbols.map")) == Map(names), "mapping is incomplete or modified");
        Need(Directory.GetFiles(directory, "*.obj").Length == members.Count, "unexpected/missing object member");
        foreach (var m in members)
        {
            byte[] bytes = File.ReadAllBytes(Path.Combine(directory, m.Output));
            Need(bytes.SequenceEqual(m.Object.Rename(names)), "object bytes/metadata differ: " + m.Output);
            var rewritten = new ObjectFile(bytes);
            Need(!rewritten.Symbols.Any(s => s.External && names.Contains(s.Name)), "unprefixed vendor definition/reference: " + m.Output);
            m.Sha256 = Hash(bytes);
            m.Definitions = rewritten.Symbols.Count(s => s.Definition && s.Name.StartsWith(Prefix, StringComparison.Ordinal));
            m.References = rewritten.Symbols.Count(s => s.External && !s.Definition && s.Name.StartsWith(Prefix, StringComparison.Ordinal));
            m.CompilerMetadata = rewritten.CompilerDefinitions.Count;
        }
        return members.ToArray();
    }
    // Compile first-party consumers against the unmodified upstream/CRT
    // declarations, then map only labels owned by the vendor namespace. This
    // includes matching CRT inline COMDAT copies, but never unrelated public
    // API definitions or undefined CRT imports. /FI macros would be invalid for
    // guarded UCRT declarations such as vsnprintf and decorated constants.
    public static Member[] Consumers(string[] vendorInputs, string[] consumerInputs, string directory, bool write)
    {
        Audit(vendorInputs, directory);
        var names = Names(ReadInputs(vendorInputs));
        var members = ReadInputs(consumerInputs);
        foreach (var m in members) m.Output = "c" + m.Output.Substring(1);
        string output = Path.Combine(directory, "consumers");
        if (write)
        {
            Need(!Directory.Exists(output), "consumer output directory must be new");
            Directory.CreateDirectory(output);
        }
        else Need(Directory.GetFiles(output, "*.obj").Length == members.Count, "unexpected/missing consumer object");
        foreach (var m in members)
        {
            byte[] expected = m.Object.Rename(names);
            string path = Path.Combine(output, m.Output);
            if (write) File.WriteAllBytes(path, expected);
            byte[] bytes = File.ReadAllBytes(path);
            Need(bytes.SequenceEqual(expected), "consumer bytes/metadata differ: " + m.Output);
            var rewritten = new ObjectFile(bytes);
            Need(!rewritten.Symbols.Any(s => s.External && names.Contains(s.Name)), "unprefixed consumer definition/reference");
            m.Sha256 = Hash(bytes);
            m.Definitions = rewritten.Symbols.Count(s => s.Definition && s.Name.StartsWith(Prefix, StringComparison.Ordinal));
            m.References = rewritten.Symbols.Count(s => s.External && !s.Definition && s.Name.StartsWith(Prefix, StringComparison.Ordinal));
            m.CompilerMetadata = rewritten.CompilerDefinitions.Count;
        }
        return members.ToArray();
    }
    public static Member[] AuditFlat(string library, string[] objects)
    {
        byte[] archive = File.ReadAllBytes(library);
        Need(archive.Length >= 8 && Encoding.ASCII.GetString(archive, 0, 8) == "!<arch>\n", "flat COFF archive required");
        var expected = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string path in objects)
        {
            string name = Path.GetFileName(path);
            Need(!expected.ContainsKey(name), "duplicate object basename: " + name);
            // Validate each expected object too; an archive-of-archives cannot
            // enter through an input filename with an .obj extension.
            byte[] bytes = File.ReadAllBytes(path);
            new ObjectFile(bytes);
            expected.Add(name, Hash(bytes));
        }
        Need(expected.Count > 0, "empty flat object set");
        var members = ReadInputs(new string[] { library });
        Need(members.Count == expected.Count, "flat archive member count mismatch");
        var observed = new HashSet<string>(StringComparer.Ordinal);
        foreach (Member m in members)
        {
            string name = m.Name.Replace('\\', '/');
            name = name.Substring(name.LastIndexOf('/') + 1);
            Need(observed.Add(name), "duplicate archive member basename: " + name);
            Need(expected.ContainsKey(name) && expected[name] == m.OriginalSha256, "unexpected/mutated archive member: " + name);
            m.Output = name; m.Sha256 = m.OriginalSha256;
            m.Definitions = m.Object.Symbols.Count(s => s.Definition && s.Name.StartsWith(Prefix, StringComparison.Ordinal));
            m.References = m.Object.Symbols.Count(s => s.External && !s.Definition && s.Name.StartsWith(Prefix, StringComparison.Ordinal));
            m.CompilerMetadata = m.Object.CompilerDefinitions.Count;
        }
        return members.ToArray();
    }
}
