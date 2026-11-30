# Installs asafe.exe into %LOCALAPPDATA%\asafe (override with ASAFE_INSTALL_DIR).
$ErrorActionPreference = 'Stop'

$repo = 's-a-tanjim/asafe'
$dir = if ($env:ASAFE_INSTALL_DIR) { $env:ASAFE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'asafe' }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory -Force -Path $tmp, $dir | Out-Null

try {
    $archive = Join-Path $tmp 'asafe.tar.gz'
    Invoke-WebRequest "https://github.com/$repo/releases/latest/download/asafe-windows-x86_64.tar.gz" -OutFile $archive
    tar -xzf $archive -C $tmp asafe.exe
    if ($LASTEXITCODE -ne 0) { throw 'could not unpack the asafe archive' }
    Copy-Item (Join-Path $tmp 'asafe.exe') (Join-Path $dir 'asafe.exe') -Force
} finally {
    Remove-Item -Recurse -Force $tmp
}

Write-Host "Installed $dir\asafe.exe"
if (($env:Path -split ';') -notcontains $dir) { Write-Host "Add $dir to your PATH." }
Write-Host "For automatic checks across projects, add the hook to your agent's user settings (see README)."
