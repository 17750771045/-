# ============================================================
#  God.dll loader (32-bit)
#
#  MUST run with 32-bit PowerShell:
#    C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -ExecutionPolicy Bypass -File load_god.ps1
#
#  Purpose:
#    1) Load God.dll and list exported function addresses
#    2) Try to call MakeSGDFile to generate a .sgd sample
#    3) Use with x64dbg: breakpoint at God.dll + 0x11070 (RC4 KSA) to dump the 16-byte key
# ============================================================

$ErrorActionPreference = 'Stop'

# must be 32-bit process
if ([IntPtr]::Size -ne 4) {
    Write-Host "[!] This is a 64-bit process, cannot load 32-bit God.dll" -ForegroundColor Red
    Write-Host "    Run with: C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -File load_god.ps1"
    exit 1
}

$godPath = 'd:\bjc_workspace\waterRPA\itensoft_extract\God.dll'
if (-not (Test-Path $godPath)) { Write-Host "[!] Not found: $godPath"; exit 1 }

Add-Type @"
using System;
using System.Runtime.InteropServices;

public static class Native
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibrary(string path);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr module, string name);

    [DllImport("kernel32.dll")]
    public static extern bool FreeLibrary(IntPtr module);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int MakeSGDFile(
        IntPtr p1,   // source file path (LPSTR)
        IntPtr p2,   // 64-byte identifier block
        IntPtr p3,
        IntPtr p4,
        IntPtr p5,   // password (LPSTR, 16 bytes)
        IntPtr p6
    );

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int LoadLicense(IntPtr licenseStr);  // ret 0x4, 1 arg
}
"@

$h = [Native]::LoadLibrary($godPath)
if ($h -eq [IntPtr]::Zero) {
    Write-Host "[!] LoadLibrary failed, err $([System.Runtime.InteropServices.Marshal]::GetLastWin32Error())" -ForegroundColor Red
    exit 1
}
Write-Host "[+] God.dll loaded, handle = 0x$($h.ToString('X'))" -ForegroundColor Green

$exports = @(
    'MakeSGDFile', 'ExtractSGDFile', 'MakeExeFile', 'MakeZipFile',
    'LoadLicense', 'CalcCode', 'GetDiskInformation', 'AddFullIdentity'
)
$base = $h.ToInt64()
Write-Host "`n=== Exports (RVA = VA - base 0x$($base.ToString('X'))) ==="
foreach ($name in $exports) {
    $p = [Native]::GetProcAddress($h, $name)
    if ($p -ne [IntPtr]::Zero) {
        $rva = [uint32]($p.ToInt64() - $base)
        Write-Host ("  {0,-22} VA=0x{1:X8}  RVA=0x{2:X}" -f $name, $p.ToInt64(), $rva)
    } else {
        Write-Host "  $name  ->  not found"
    }
}

Write-Host "`n[debug] RC4 KSA breakpoint: God.dll + 0x11070" -ForegroundColor Cyan
Write-Host "[debug] On hit, ECX = the 16-byte RC4 key" -ForegroundColor Cyan

# ---- 1) LoadLicense (init global object 0x100457bc) ----
Write-Host "`n=== LoadLicense ===" -ForegroundColor Yellow
$ll = [Native]::GetProcAddress($h, 'LoadLicense')
if ($ll -ne [IntPtr]::Zero) {
    $llFn = [System.Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer(
        $ll, [Native+LoadLicense])
    $lic = [System.Runtime.InteropServices.Marshal]::StringToHGlobalAnsi('demo')
    try {
        $lr = $llFn.Invoke($lic)
        Write-Host "LoadLicense returned = $lr" -ForegroundColor Cyan
    } catch {
        Write-Host "[!] LoadLicense exception: $($_.Exception.Message)" -ForegroundColor Red
    } finally {
        [System.Runtime.InteropServices.Marshal]::FreeHGlobal($lic)
    }
}

# ---- 2) MakeSGDFile ----
Write-Host "`n=== Trying MakeSGDFile ===" -ForegroundColor Yellow

$make = [Native]::GetProcAddress($h, 'MakeSGDFile')
if ($make -eq [IntPtr]::Zero) { Write-Host "[!] MakeSGDFile not found"; exit 1 }

$fn = [System.Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer(
    $make, [Native+MakeSGDFile])

$src = 'd:\bjc_workspace\waterRPA\sgd_decrypt\sample.txt'
$pwd = '0123456789abcdef'

if (-not (Test-Path $src)) { Set-Content -Path $src -Value 'itensoft sgd sample' -NoNewline }

$p1 = [System.Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($src)
$p5 = [System.Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($pwd)

try {
    $ret = $fn.Invoke($p1, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, $p5, [IntPtr]::Zero)
    Write-Host "MakeSGDFile returned = $ret" -ForegroundColor Cyan
} catch {
    Write-Host "[!] Call exception: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "    Expected (params unconfirmed). Attach x64dbg, set breakpoint at God.dll + 0x11070, re-run."
} finally {
    [System.Runtime.InteropServices.Marshal]::FreeHGlobal($p1)
    [System.Runtime.InteropServices.Marshal]::FreeHGlobal($p5)
}

[Native]::FreeLibrary($h) | Out-Null
Write-Host "`n[+] Done"
