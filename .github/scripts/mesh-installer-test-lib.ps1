# Helpers shared by the Windows installer tests (mesh-node-installer-test-windows.ps1
# and mesh-device-smoke-windows.ps1). Dot-source it from a script that has
# defined Fail([string]).
#
# The installers are run under both PowerShell 7 (`pwsh`) and Windows
# PowerShell 5.1 (`powershell.exe`): Invoke-InstallerIn takes the shell.

$StandInDir = "C:\Users\Public\anixops-standin"

# Compiles the stand-in for anixops-mesh.exe (mesh-installer-standin.cs) with
# the .NET Framework compiler that ships with Windows.
function New-StandIn([string]$Out, [string[]]$Defines = @()) {
    $csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    if (-not (Test-Path -LiteralPath $csc)) { Fail "no csc.exe at $csc" }
    $source = Join-Path $PSScriptRoot "mesh-installer-standin.cs"
    $arguments = @("/nologo", "/optimize", "/out:$Out", "/r:System.ServiceProcess.dll")
    if ($Defines.Count -gt 0) { $arguments += ("/define:" + ($Defines -join ";")) }
    $arguments += $source
    & $csc @arguments
    if ($LASTEXITCODE -ne 0) { Fail "compiling the stand-in failed ($LASTEXITCODE)" }
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

# Trusts the private CA of the origin in the machine store (both PowerShells
# use it for https downloads); removes it again.
function Add-TestCa([string]$CaFile) {
    & certutil.exe -addstore -f Root $CaFile | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "could not trust the test CA" }
}
function Remove-TestCa {
    & certutil.exe -delstore Root "anixops-mesh-ci-ca" *> $null
}

# Starts the https origin (mesh-installer-origin.py) for the files in $Www;
# returns @{ Process; Url } with the https base URL.
function Start-Origin([string]$Www, [string]$Certs) {
    $parent = Split-Path -Parent $Www
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $parent "origin.port")
    $process = Start-Process -PassThru -NoNewWindow python -ArgumentList @(
        (Join-Path $PSScriptRoot "mesh-installer-origin.py"),
        "--cert", (Join-Path $Certs "leaf.pem"), "--key", (Join-Path $Certs "leaf.key"), "--dir", $Www)
    for ($i = 0; $i -lt 20 -and -not (Test-Path -LiteralPath (Join-Path $parent "origin.port")); $i++) { Start-Sleep -Seconds 1 }
    if (-not (Test-Path -LiteralPath (Join-Path $parent "origin.port"))) { Fail "the https origin did not start" }
    $port = (Get-Content -Raw -LiteralPath (Join-Path $parent "origin.port")).Trim()
    return @{ Process = $process; Url = "https://localhost:$port" }
}

# Runs an installer under one shell ("pwsh" or "powershell"); returns
# @{ Code; Output } and prints the output. Output is the text with line
# breaks joined: pwsh's error view wraps a long message and prefixes each
# continuation line with "|", which would split the phrases the tests look
# for.
function Invoke-InstallerIn([string]$Shell, [string]$Script, [string[]]$Arguments) {
    $exe = if ($Shell -eq "pwsh") { "pwsh" } else { "powershell.exe" }
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = (& $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script @Arguments 2>&1 | Out-String)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    Write-Host "[$Shell] exit $code"
    Write-Host $output
    $joined = ($output -replace '\s*\r?\n\s*(\|\s+)?', ' ')
    return @{ Code = $code; Output = $joined }
}

# What the data folder holds besides what the installers keep: no staging
# folder may be left behind.
function Assert-NoStaging([string]$DataDir) {
    $left = @(Get-ChildItem -LiteralPath $DataDir -Directory -Filter "staging-*" -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) { Fail "a staging folder was left behind: $($left[0].FullName)" }
}

# The process behind a running service: its id and the hash of its program.
function Get-ServiceProcess([string]$Name) {
    $service = Get-CimInstance Win32_Service -Filter "Name='$Name'"
    if ($null -eq $service -or $service.ProcessId -eq 0) { return $null }
    $process = Get-Process -Id $service.ProcessId
    return @{ Id = $service.ProcessId; Hash = (Get-Sha256 $process.Path) }
}
