<#
.SYNOPSIS
  Builds myappnet.exe with MSVC - no CMake required.

.PARAMETER Configuration
  Release (default) or Debug.
#>
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$project = $PSScriptRoot
$build = Join-Path $project 'build'
$objApp = Join-Path $build 'obj-app'
foreach ($d in @($build, $objApp)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}

function Find-VcVars64 {
    $roots = @(
        'C:\Program Files\Microsoft Visual Studio\2022',
        'C:\Program Files (x86)\Microsoft Visual Studio\2022'
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $found = Get-ChildItem -LiteralPath $root -Recurse -Filter 'vcvars64.bat' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -like '*VC\Auxiliary\Build\vcvars64.bat' } |
            Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    throw 'vcvars64.bat not found. Install Visual Studio 2022 with the C++ workload.'
}

$vcvars = Find-VcVars64

function Invoke-BuildCmd([string]$CommandLine) {
    Push-Location $project
    try {
        & cmd.exe /c "`"$vcvars`" >nul 2>&1 && $CommandLine"
        if ($LASTEXITCODE -ne 0) { throw "build step failed (exit $LASTEXITCODE): $CommandLine" }
    } finally {
        Pop-Location
    }
}

$opt = if ($Configuration -eq 'Release') { '/O2' } else { '/Od /Zi /RTC1' }
$cruntime = if ($Configuration -eq 'Release') { '/MT' } else { '/MTd' }
$common = "/nologo /std:c11 /W4 /WX /utf-8 $opt $cruntime /I`"$project\src`" /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /D_CRT_SECURE_NO_WARNINGS"
$appSources = (Get-ChildItem (Join-Path $project 'src\*.c') | ForEach-Object { $_.FullName }) -join ' '

# Resources for the app (icon + manifest + embedded WinDivert binaries).
Invoke-BuildCmd "rc /nologo /fo `"$build\myappnet.res`" `"$project\myappnet.rc`""

$appExe = Join-Path $build 'myappnet.exe'
Invoke-BuildCmd "cl $common /Fo`"$objApp/`" /Fd`"$build\myappnet.pdb`" $appSources `"$build\myappnet.res`" /Fe:`"$appExe`" /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib ws2_32.lib iphlpapi.lib advapi32.lib comdlg32.lib shell32.lib ole32.lib oleaut32.lib taskschd.lib"
Write-Host "Built $appExe"
