<#
.SYNOPSIS
  Builds myappnet.exe (and the test binary) with MSVC - no CMake required.

.PARAMETER Configuration
  Release (default) or Debug.

.PARAMETER SkipTests
  Only build myappnet.exe, not myappnet-tests.exe.

.PARAMETER RunTests
  Run myappnet-tests.exe after building.
#>
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',
    [switch]$SkipTests,
    [switch]$RunTests
)

$ErrorActionPreference = 'Stop'
$project = $PSScriptRoot
$build = Join-Path $project 'build'
$objApp = Join-Path $build 'obj-app'
$objTest = Join-Path $build 'obj-test'
foreach ($d in @($build, $objApp, $objTest)) {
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
$testSources = ((Get-ChildItem (Join-Path $project 'src\*.c') |
    Where-Object { $_.Name -ne 'main.c' } |
    ForEach-Object { $_.FullName }) -join ' ') + ' ' + (Join-Path $project 'tests\tests.c')

# Resources for the app (icon + manifest + embedded WinDivert binaries).
Invoke-BuildCmd "rc /nologo /fo `"$build\myappnet.res`" `"$project\myappnet.rc`""

$appExe = Join-Path $build 'myappnet.exe'
Invoke-BuildCmd "cl $common /Fo`"$objApp/`" /Fd`"$build\myappnet.pdb`" $appSources `"$build\myappnet.res`" /Fe:`"$appExe`" /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib ws2_32.lib iphlpapi.lib advapi32.lib comdlg32.lib shell32.lib"
Write-Host "Built $appExe"

if (-not $SkipTests) {
    Push-Location (Join-Path $project 'tests')
    try {
        & cmd.exe /c "`"$vcvars`" >nul 2>&1 && rc /nologo /fo `"$build\testrc.res`" testrc.rc"
        if ($LASTEXITCODE -ne 0) { throw 'test resource build failed' }
    } finally {
        Pop-Location
    }
    $testExe = Join-Path $build 'myappnet-tests.exe'
    Invoke-BuildCmd "cl $common /Fo`"$objTest/`" /Fd`"$build\myappnet-tests.pdb`" $testSources `"$build\testrc.res`" /Fe:`"$testExe`" /link /SUBSYSTEM:CONSOLE user32.lib gdi32.lib ws2_32.lib iphlpapi.lib advapi32.lib comdlg32.lib shell32.lib"
    Write-Host "Built $testExe"

    # Administrator-only end-to-end driver (WinDivert interception).
    $e2eSources = ((Get-ChildItem (Join-Path $project 'src\*.c') |
        Where-Object { $_.Name -ne 'main.c' } |
        ForEach-Object { $_.FullName }) -join ' ') + ' ' + (Join-Path $project 'tests\e2e.c')
    $e2eExe = Join-Path $build 'myappnet-e2e.exe'
    Invoke-BuildCmd "cl $common /Fo`"$objTest/`" /Fd`"$build\myappnet-e2e.pdb`" $e2eSources `"$build\testrc.res`" /Fe:`"$e2eExe`" /link /SUBSYSTEM:CONSOLE user32.lib gdi32.lib ws2_32.lib iphlpapi.lib advapi32.lib comdlg32.lib shell32.lib"
    Write-Host "Built $e2eExe"
    if ($RunTests) {
        & $testExe
        if ($LASTEXITCODE -ne 0) { throw "tests failed (exit $LASTEXITCODE)" }
    }
}
