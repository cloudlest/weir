[CmdletBinding()]
param(
    [string]$Prefix = "$env:ProgramFiles\Weir",
    [string]$Optimize = "ReleaseSafe",
    [switch]$NoBuild
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Run this script from an Administrator PowerShell prompt." -ForegroundColor Red
    Read-Host "Press Enter to exit" | Out-Null
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot

if (-not $NoBuild) {
    Push-Location $root
    try {
        & zig build "-Doptimize=$Optimize"
        if ($LASTEXITCODE -ne 0) { throw "zig build failed ($LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

$service = Get-Service -Name "Weir" -ErrorAction SilentlyContinue
if ($null -ne $service -and $service.Status -ne "Stopped") {
    Stop-Service -Name "Weir" -Force
    $service.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
}

New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
foreach ($name in @("weir.exe", "weir-daemon.exe", "weir-gui.exe")) {
    Copy-Item -Force (Join-Path $root "zig-out\bin\$name") (Join-Path $Prefix $name)
}

$daemonPath = Join-Path $Prefix "weir-daemon.exe"
if ($null -eq $service) {
    & sc.exe create Weir "binPath= `"$daemonPath`"" start= auto DisplayName= "Weir Network Monitor" | Out-Null
} else {
    & sc.exe config Weir "binPath= `"$daemonPath`"" start= auto | Out-Null
}
& sc.exe start Weir | Out-Null

$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$parts = if ($machinePath) { $machinePath.Split(";") | Where-Object { $_ -ne "" } } else { @() }
if ($parts -notcontains $Prefix) {
    [Environment]::SetEnvironmentVariable("Path", (($parts + $Prefix) -join ";"), "Machine")
}

$programs = [Environment]::GetFolderPath("CommonPrograms")
$shortcutPath = Join-Path $programs "Weir.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = Join-Path $Prefix "weir-gui.exe"
$shortcut.WorkingDirectory = $Prefix
$shortcut.Description = "Network monitor and traffic policy manager"
$shortcut.IconLocation = (Join-Path $Prefix "weir-gui.exe") + ",0"
$shortcut.Save()

Write-Host "Installed Weir to $Prefix." -ForegroundColor Green
Read-Host "Press Enter to exit" | Out-Null
