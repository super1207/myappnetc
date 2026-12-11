$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'myappnet.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    throw "myappnet.exe was not found beside this script: $exe"
}
# The executable embeds a requireAdministrator manifest, so Windows shows the
# UAC prompt on launch; no explicit RunAs verb is needed.
Start-Process -FilePath $exe -WorkingDirectory $PSScriptRoot
