$ErrorActionPreference = 'Stop'
if ([IntPtr]::Size -ne 4) { Write-Host "[!] need 32-bit powershell"; exit 1 }
$godPath = 'd:\bjc_workspace\waterRPA\itensoft_extract\God.dll'

$cs = @'
using System;
using System.Runtime.InteropServices;
public static class Native2 {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibrary(string path);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr m, string n);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int LoadLicense(IntPtr license);
}
'@
Add-Type -TypeDefinition $cs

$h = [Native2]::LoadLibrary($godPath)
if ($h -eq [IntPtr]::Zero) { Write-Host "load fail"; exit 1 }
$base = $h.ToInt64()
Write-Host ("[+] base = 0x{0:X}" -f $base)

function Get-Hex([long]$addr, [int]$len) {
    $b = New-Object byte[] $len
    [System.Runtime.InteropServices.Marshal]::Copy([IntPtr]$addr, $b, 0, $len)
    return ([BitConverter]::ToString($b) -replace '-','').ToLower()
}

Write-Host ("[before] 0x45dd4 = " + (Get-Hex ($base + 0x45dd4) 16))

$ll = [Native2]::GetProcAddress($h, 'LoadLicense')
if ($ll -ne [IntPtr]::Zero) {
    $fn = [System.Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($ll, [Native2+LoadLicense])
    $lic = [System.Runtime.InteropServices.Marshal]::StringToHGlobalAnsi('demo')
    $r = $fn.Invoke($lic)
    Write-Host "[+] LoadLicense returned = $r"
    [System.Runtime.InteropServices.Marshal]::FreeHGlobal($lic)
}

Write-Host ("[after ] 0x45dd4 = " + (Get-Hex ($base + 0x45dd4) 16))

$objPtr = [System.Runtime.InteropServices.Marshal]::ReadInt32([IntPtr]($base + 0x457bc))
Write-Host ("[after ] obj ptr (0x457bc) = 0x{0:X}" -f $objPtr)
if ($objPtr -ne 0) {
    Write-Host ("[after ] key_source (obj+5) = " + (Get-Hex ([int64]$objPtr + 5) 16))
}
