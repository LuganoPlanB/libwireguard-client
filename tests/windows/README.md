# Native Windows development environment probe

This isolated probe checks prerequisites; it does not build or qualify the SDK.
Production target selection still requires a supported Linux target.

From a fresh, noninteractive **64-bit PowerShell 7** process on
Windows x64, run the following from the source directory (spaces are supported):

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\ci\windows.ps1
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\environment.Tests.ps1 -Native
```

`ci/windows.ps1` finds the latest complete C++ installation using the Visual
Studio Installer's `vswhere.exe`, activates `VsDevCmd.bat` with x64 host and
target arguments, and checks compiler, librarian, linker, binary inspector,
CMake, its sibling CTest, Ninja, SDK headers and x64 SDK libraries. It reports their selected paths
and versions as JSON, reading numeric file-version metadata for MSVC tools and
using `--version` for CMake, CTest and Ninja. It requires MSVC 19.28 or later,
CMake and CTest 3.21 or later (for CTest JUnit output), and
Ninja 1.10 or later; later ABI probes must verify actual language and CRT behavior.
Install missing prerequisites separately. The entry point changes only its own
process environment; it installs nothing and makes no machine-wide changes.
Use the host's approved execution policy. Yoga permits the PowerShell 7 route
under its existing RemoteSigned policy; Windows PowerShell 5.1 blocked script
execution and is unverified. The probe does not change or bypass that policy.

Failures exit nonzero with a `WGC_WINDOWS_*` diagnostic before any build.
For example, `-TargetArchitecture x86` is rejected. An incompatible SDK or a
missing tool fails too; GNU `link.exe` cannot satisfy the linker check. Reports
contain only the named toolchain fields, never an environment dump. Keep the
source and tools trusted: Visual Studio's setup script is executed locally.

The tests need no Pester installation. Without `-Native` they exercise only
validation using temporary files, on PowerShell for Windows or Linux. They
cover missing tools, wrong host/target, shadowed linker, missing/stale SDK,
paths with spaces, rejected CMake/CTest 3.20, missing or unrelated CTest,
exact version arguments and PE version metadata without
executing MSVC help. `-Native` additionally runs the real entry twice in separate
clean child shells. Put the **project itself in a path with spaces** for the
native run. Its child shells clear the developer environment and restore
Visual Studio's pre-activation PATH when available, retaining standalone tools
installed on the ordinary user PATH.
Exit zero plus fixture checks on Linux is not evidence of native tool readiness.

## Standalone LLP64 ABI probe

From the same source tree on Yoga, choose an absolute, new scratch directory:

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\abi.Tests.ps1 -WorkDirectory 'C:\owned scratch\abi candidate'
```

This builds the unchanged public header as C17 and C++20 with a test-only C++20
static library, separately in Debug (`/MTd`) and Release (`/MT`). Both clients
check a round trip through fixed-width fields and pointers; compile-time checks
cover all public structure offsets, sizes/alignment, constants and `__cdecl`
function types. The library uses C++ allocation and exception containment.
It implements only `wgc_abi_exchange`, never the production API. It performs no
networking and links no vendor code. It makes no production Windows support claim.

The runner retains verbose build logs, compile commands, CTest JUnit output,
binary SHA256 values and raw `dumpbin` headers, directives and imports. It
requires both named clients to execute in each configuration and an independent
x64 machine observation for the library and each client. Static runtime
directives must match the configuration; imports are restricted to `KERNEL32.dll`,
the Windows process, memory and other base APIs needed by the static CRT. A
static CRT executable still depends on Windows system DLLs. Any other import
keeps this small probe's inspection gate open for investigation.

Three direct compiler controls must fail with their expected diagnostics and
produce no object: the actual Hostx64/x86 compiler (`WGC_ABI_TARGET`), `/Zp1`
packing (`WGC_ABI_LAYOUT`), and `/MD` (`WGC_ABI_CRT`). A missing x86 compiler
fails this control instead of skipping it. The scratch directory must be new;
existing directories are rejected so prior binaries cannot satisfy the run.
Compiler caching is bypassed for these toolchain diagnostic probes.

On Linux, `pwsh -NoLogo -NoProfile -NonInteractive -File
tests/windows/inspection.Tests.ps1` exercises 19 synthetic inspection cases,
including wrong/mixed COFF machines, wrong CRT and unexpected imports. These
fixture passes do not establish native binary properties. The standalone CMake
project also rejects Linux and cross compilation; production build selection
and the public header remain unchanged.
