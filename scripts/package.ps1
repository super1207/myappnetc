param(
    [string]$Output = (Join-Path $PSScriptRoot '../dist/windows-amd64')
)

$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Copy-IfDifferent([string]$Source, [string]$Destination) {
    if (Test-Path -LiteralPath $Destination) {
        $sourceHash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash
        $destinationHash = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash
        if ($sourceHash -eq $destinationHash) { return }
    }
    Copy-Item -LiteralPath $Source -Destination $Destination -Force
}

$scratchRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode'
New-Item -ItemType Directory -Force -Path $scratchRoot | Out-Null
$scratch = Join-Path $scratchRoot ('myappnet-package-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
try {
    $Output = [IO.Path]::GetFullPath($Output)
    New-Item -ItemType Directory -Force -Path $Output | Out-Null

    # Build the C executable (embeds manifest, icon and official WinDivert binaries).
    & (Join-Path $project 'build.ps1') -Configuration Release -SkipTests
    if ($LASTEXITCODE -ne 0) { throw 'myappnet build failed' }
    Copy-Item -LiteralPath (Join-Path $project 'build\myappnet.exe') -Destination (Join-Path $Output 'myappnet.exe') -Force

    $archive = Join-Path $scratch 'WinDivert.zip'
    $url = 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip'
    Invoke-WebRequest $url -OutFile $archive
    $expected = '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15'
    $actual = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw 'Official WinDivert archive SHA-256 mismatch' }

    Expand-Archive -LiteralPath $archive -DestinationPath $scratch
    $runtime = Join-Path $scratch 'WinDivert-2.2.2-A'
    $driver = Join-Path $runtime 'x64/WinDivert64.sys'
    if ((Get-AuthenticodeSignature -LiteralPath $driver).Status -ne 'Valid') {
        throw 'WinDivert64.sys signature is not valid on this Windows machine'
    }
    $embedded = @(
        @((Join-Path $project 'binaries\WinDivert.dll'), (Join-Path $runtime 'x64\WinDivert.dll')),
        @((Join-Path $project 'binaries\WinDivert64.sys'), $driver)
    )
    foreach ($pair in $embedded) {
        if ((Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $pair[1] -Algorithm SHA256).Hash) {
            throw "Embedded WinDivert file does not match the official distribution: $($pair[0])"
        }
    }

    # Remove artifacts left by older package runs.
    Remove-Item -LiteralPath @(
        (Join-Path $Output 'config.example.json'),
        (Join-Path $Output 'start-admin.cmd'),
        (Join-Path $Output 'start-admin.ps1')
    ) -Force -ErrorAction SilentlyContinue

    # WinDivert.dll and WinDivert64.sys are embedded in myappnet.exe and released
    # at runtime; only the upstream notices are shipped separately.
    Remove-Item -LiteralPath (Join-Path $Output 'WinDivert.dll'), (Join-Path $Output 'WinDivert64.sys') -Force -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $runtime 'LICENSE') (Join-Path $Output 'WinDivert-LICENSE.txt')
    Copy-Item (Join-Path $runtime 'README') (Join-Path $Output 'WinDivert-README.txt')
    Copy-Item (Join-Path $project 'LICENSE') $Output
    Copy-Item (Join-Path $project 'THIRD_PARTY_NOTICES.md') $Output
    Copy-Item (Join-Path $project 'README.md') $Output
    $licenses = Join-Path $Output 'licenses'
    New-Item -ItemType Directory -Force -Path $licenses | Out-Null
    Copy-Item (Join-Path $project 'licenses\*') -Destination $licenses

    Write-Host "MyAppNet (C) package ready: $Output"
    Write-Host 'Launch myappnet.exe (Windows shows the UAC prompt).'
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
