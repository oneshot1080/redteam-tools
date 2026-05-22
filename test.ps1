
$dllPath = (Resolve-Path ".\zig-out\bin\OnedriveUpdate.dll").Path
$signature = @"
using System;
using System.Runtime.InteropServices;
public class ZigTest
{
[DllImport(@"$dllPath", CallingConvention = CallingConvention.Cdecl)]
public static extern void OpenProject();
}
"@
Add-Type -TypeDefinition $signature
[ZigTest]::OpenProject()