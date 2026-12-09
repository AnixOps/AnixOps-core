# Smoke test of the device without the Agent on Windows: installs it with
# install-device-windows.ps1 against a stand-in for Control
# (mesh-device-mock-control.py, private CA from mesh-device-certs.sh), and
# checks that
#   - the device enrolls, runs as the service AnixOpsMeshDevice and reports;
#   - the state directory is open to SYSTEM and the administrators only,
#     with nothing inherited, and the service logs to device.log there;
#   - running the installer again keeps the enrolment;
#   - a revoked token stops the service, removes the token, is reported to
#     the service manager as a clean stop and is not restarted;
#   - installing again from https downloads (a local origin, private CA) over
#     the running device works under PowerShell 7 and Windows PowerShell 5.1;
#     a checksum mismatch or a download redirected to http changes nothing;
#     a build that does not start is replaced by the previous program and
#     the old service runs again (stand-in build, mesh-installer-standin.cs);
#     a backup left in previous-device makes the installer refuse, with no
#     change, unless -DiscardPrevious is given;
#   - -Uninstall removes the service and the program and keeps the state,
#     -Purge removes the state.
# Runs as Administrator (GitHub's Windows runners).
#
#   mesh-device-smoke-windows.ps1 -Binary EXE -Wintun DLL -Work DIR
#
# DIR\certs holds the output of mesh-device-certs.sh.

param(
    [Parameter(Mandatory = $true)][string]$Binary,
    [Parameter(Mandatory = $true)][string]$Wintun,
    [Parameter(Mandatory = $true)][string]$Work
)

Set-StrictMode -Version 3
$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$installer = Join-Path $root "apps\mesh-node\install\install-device-windows.ps1"
$serviceName = "AnixOpsMeshDevice"
$state = Join-Path $env:ProgramData "AnixOps\Mesh\device"
$programDir = Join-Path $env:ProgramFiles "AnixOps\Mesh\device"
$bin = Join-Path $programDir "anixops-mesh.exe"
$mock = Join-Path $Work "mock"
$certs = Join-Path $Work "certs"

function Fail([string]$Message) {
    Write-Host "::error::$Message"
    $log = Join-Path $state "device.log"
    if (Test-Path -LiteralPath $log) { Get-Content -Tail 50 -LiteralPath $log }
    throw $Message
}

function Wait-For([string]$What, [int]$Seconds, [scriptblock]$Check) {
    for ($i = 0; $i -lt $Seconds; $i++) {
        if (& $Check) { return }
        Start-Sleep -Seconds 1
    }
    Fail "timed out waiting for $What"
}

function Count([string]$Kind) {
    $path = Join-Path $mock "$Kind.count"
    if (Test-Path -LiteralPath $path) { return [int](Get-Content -Raw -LiteralPath $path) }
    return 0
}

. (Join-Path $PSScriptRoot "mesh-installer-test-lib.ps1")

function Invoke-Installer([string[]]$Arguments) {
    & pwsh -NoProfile -File $installer @Arguments
    if ($LASTEXITCODE -ne 0) { Fail "the installer failed ($LASTEXITCODE)" }
}

function Device-Running([string]$Hash, [string]$Case) {
    if ((Get-Service -Name $serviceName).Status -ne "Running") { Fail "${Case}: the service is not running" }
    if ((Get-Sha256 $bin) -ne $Hash) { Fail "${Case}: the installed program is not the expected build" }
    & $bin device-status --state-dir $state | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "${Case}: device-status does not answer" }
    if (Test-Path -LiteralPath (Join-Path $env:ProgramData "AnixOps\Mesh\previous-device")) { Fail "${Case}: the backup was left behind" }
    Assert-NoStaging (Join-Path $env:ProgramData "AnixOps\Mesh")
}

New-Item -ItemType Directory -Force -Path $mock | Out-Null
# The workflow makes the certificates first (mesh-device-certs.sh, in Git
# Bash): `bash` from here could be another one.
if (-not (Test-Path -LiteralPath (Join-Path $certs "leaf.pem"))) { Fail "no certificates in $certs" }
# Unbuffered, with the output in files: a start that fails or hangs on a slow
# runner leaves something to read (the wait below prints it).
$mockOut = Join-Path $Work "mock-control.out.log"
$mockErr = Join-Path $Work "mock-control.err.log"
function Show-Mock([string]$Header) {
    Write-Host "::group::$Header"
    foreach ($file in @($mockOut, $mockErr)) {
        Write-Host "--- $file"
        if (Test-Path -LiteralPath $file) { Get-Content -Tail 50 -LiteralPath $file }
    }
    Write-Host "::endgroup::"
}
$server = Start-Process -PassThru -NoNewWindow python `
    -RedirectStandardOutput $mockOut -RedirectStandardError $mockErr -ArgumentList @(
    "-u", (Join-Path $root ".github\scripts\mesh-device-mock-control.py"),
    "--cert", (Join-Path $certs "leaf.pem"), "--key", (Join-Path $certs "leaf.key"), "--dir", $mock)
try {
    $portFile = Join-Path $mock "port"
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $portFile)) {
        if ($server.HasExited) {
            Show-Mock "the mock Control exited"
            Fail "the mock Control exited with code $($server.ExitCode) before it listened"
        }
        if ($stopwatch.Elapsed.TotalSeconds -ge 20) {
            Show-Mock "the mock Control did not listen"
            Fail "timed out waiting for the mock Control (process alive: $(-not $server.HasExited), pid $($server.Id))"
        }
        Start-Sleep -Milliseconds 250
    }
    $control = "https://localhost:" + (Get-Content -Raw -LiteralPath (Join-Path $mock "port")).Trim()
    $binarySha = (Get-FileHash -Algorithm SHA256 -LiteralPath $Binary).Hash
    $wintunSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $Wintun).Hash
    $credential = Join-Path $Work "credential"
    [IO.File]::WriteAllText($credential, "mse_ci-smoke`n")

    Write-Host "::group::Install and enroll"
    Invoke-Installer @("-BinaryFile", $Binary, "-BinarySha256", $binarySha,
        "-WintunFile", $Wintun, "-WintunSha256", $wintunSha,
        "-Control", $control, "-TokenFile", $credential,
        "-Latency", "cn=30", "-CaFile", (Join-Path $certs "ca.pem"))
    Write-Host "::endgroup::"
    if ((Count "enroll") -ne 1) { Fail "the device did not enroll" }
    if ((Get-Service -Name $serviceName).Status -ne "Running") { Fail "the service is not running" }
    if (Test-Path -LiteralPath (Join-Path $state "enroll-credential.tmp")) { Fail "the credential file was left behind" }

    # Open to SYSTEM and the administrators only, nothing inherited.
    $acl = Get-Acl -LiteralPath $state
    if (-not $acl.AreAccessRulesProtected) { Fail "the state directory inherits entries" }
    foreach ($rule in $acl.Access) {
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if (@("S-1-5-18", "S-1-5-32-544") -notcontains $sid) { Fail "the state directory is open to $sid" }
    }
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (@("S-1-5-18", "S-1-5-32-544") -notcontains $owner) { Fail "the state directory belongs to $owner" }

    $status = (& $bin device-status --state-dir $state) -join "`n"
    if ($LASTEXITCODE -ne 0) { Fail "device-status failed" }
    Write-Host $status
    $parsed = $status | ConvertFrom-Json
    if (-not $parsed.ok -or $parsed.device.device_id -ne 5) { Fail "unexpected status" }
    if (@($parsed.mesh.networks).Count -ne 0) { Fail "unexpected networks" }
    if ($status -match "msd_|mse_") { Fail "a token in the status" }
    # A local user without administrator rights reads the status too.
    $user = "meshci" + (Get-Random -Maximum 100000)
    $password = "P1-" + [Guid]::NewGuid().ToString("N")
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    New-LocalUser -Name $user -Password $secure -AccountNeverExpires | Out-Null
    try {
        $out = Join-Path $env:PUBLIC "mesh-device-status-$user.json"
        $process = Start-Process -FilePath $bin -ArgumentList @("device-status", "--state-dir", "`"$state`"") `
            -Credential (New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$user", $secure)) `
            -WorkingDirectory $env:PUBLIC -RedirectStandardOutput $out -NoNewWindow -Wait -PassThru
        if ($process.ExitCode -ne 0) { Fail "a user without administrator rights could not read the status ($($process.ExitCode))" }
        if (-not ((Get-Content -Raw -LiteralPath $out) -match '"device_id":5')) { Fail "unexpected status for a user" }
        Remove-Item -Force -LiteralPath $out
    } finally {
        Remove-LocalUser -Name $user -ErrorAction SilentlyContinue
    }
    Wait-For "the first report" 30 { (Count "report") -ge 1 }
    Wait-For "control_state ok" 10 { ((& $bin device-status --state-dir $state) -join "") -match '"control_state":"ok"' }
    if (-not (Test-Path -LiteralPath (Join-Path $state "device.log"))) { Fail "the service wrote no device.log" }

    Write-Host "::group::Install again"
    Invoke-Installer @("-BinaryFile", $Binary, "-BinarySha256", $binarySha,
        "-WintunFile", $Wintun, "-WintunSha256", $wintunSha)
    Write-Host "::endgroup::"
    if ((Count "enroll") -ne 1) { Fail "an enrolled device enrolled again" }
    if ((Get-Service -Name $serviceName).Status -ne "Running") { Fail "the service is not running after the second install" }

    Write-Host "::group::Download, checksum, rollback (both shells)"
    $www = Join-Path $Work "www"
    New-Item -ItemType Directory -Force -Path $www | Out-Null
    Copy-Item -Force -LiteralPath $Binary -Destination (Join-Path $www "anixops-mesh.exe")
    Copy-Item -Force -LiteralPath $Wintun -Destination (Join-Path $www "wintun.dll")
    New-StandIn (Join-Path $www "broken.exe") @("BROKEN")
    $brokenSha = Get-Sha256 (Join-Path $www "broken.exe")
    Add-TestCa (Join-Path $certs "ca.pem")
    $origin = Start-Origin $www $certs
    try {
        foreach ($shell in @("pwsh", "powershell")) {
            $good = @("-BinaryUrl", "$($origin.Url)/anixops-mesh.exe", "-BinarySha256", $binarySha,
                "-WintunUrl", "$($origin.Url)/wintun.dll", "-WintunSha256", $wintunSha)
            # Replaced from https downloads over the running, enrolled device.
            $r = Invoke-InstallerIn $shell $installer $good
            if ($r.Code -ne 0) { Fail "$shell install from https downloads failed" }
            Device-Running (Get-Sha256 $Binary) "$shell download install"
            if ((Count "enroll") -ne 1) { Fail "$shell an enrolled device enrolled again" }
            $before = (Get-ServiceProcess $serviceName).Id

            # A checksum mismatch, a wintun.dll mismatch and a redirect to http change nothing.
            foreach ($case in @(
                    @{ Name = "program"; Args = @("-BinaryUrl", "$($origin.Url)/anixops-mesh.exe", "-BinarySha256", $brokenSha, "-WintunUrl", "$($origin.Url)/wintun.dll", "-WintunSha256", $wintunSha); Match = "checksum mismatch" },
                    @{ Name = "wintun.dll"; Args = @("-BinaryUrl", "$($origin.Url)/anixops-mesh.exe", "-BinarySha256", $binarySha, "-WintunUrl", "$($origin.Url)/wintun.dll", "-WintunSha256", $binarySha); Match = "checksum mismatch" },
                    @{ Name = "redirect"; Args = @("-BinaryUrl", "$($origin.Url)/redirect-http/anixops-mesh.exe", "-BinarySha256", $binarySha, "-WintunUrl", "$($origin.Url)/wintun.dll", "-WintunSha256", $wintunSha); Match = "" })) {
                $r = Invoke-InstallerIn $shell $installer $case.Args
                if ($r.Code -eq 0) { Fail "$shell a refused $($case.Name) was accepted" }
                if ($case.Match -and $r.Output -notmatch $case.Match) { Fail "$shell no '$($case.Match)' for the $($case.Name)" }
                Device-Running (Get-Sha256 $Binary) "$shell refused $($case.Name)"
                if ((Get-ServiceProcess $serviceName).Id -ne $before) { Fail "$shell the service was restarted by a refused install" }
            }

            # A build that does not start: the previous program and service come back.
            $r = Invoke-InstallerIn $shell $installer @("-BinaryUrl", "$($origin.Url)/broken.exe", "-BinarySha256", $brokenSha,
                "-WintunUrl", "$($origin.Url)/wintun.dll", "-WintunSha256", $wintunSha)
            if ($r.Code -eq 0) { Fail "$shell a build that does not start was reported as installed" }
            if ($r.Output -notmatch "previous program was restored") { Fail "$shell the failure did not say the previous program was restored" }
            Device-Running (Get-Sha256 $Binary) "$shell start failure"
            if ((Count "enroll") -ne 1) { Fail "$shell the rollback enrolled the device again" }

            # A backup left by an earlier run is never deleted unasked: the
            # installer refuses and changes nothing, until -DiscardPrevious.
            $previousDevice = Join-Path $env:ProgramData "AnixOps\Mesh\previous-device"
            New-Item -ItemType Directory -Force -Path $previousDevice | Out-Null
            [IO.File]::WriteAllText((Join-Path $previousDevice "keep.txt"), "the only copy")
            $before = (Get-ServiceProcess $serviceName).Id
            $r = Invoke-InstallerIn $shell $installer $good
            if ($r.Code -eq 0) { Fail "$shell the installer ran over a backup left by an earlier run" }
            if ($r.Output -notmatch "DiscardPrevious") { Fail "$shell the refusal does not name -DiscardPrevious" }
            if (-not (Test-Path -LiteralPath (Join-Path $previousDevice "keep.txt"))) { Fail "$shell the refused install deleted the backup" }
            if ((Get-ServiceProcess $serviceName).Id -ne $before) { Fail "$shell the service was restarted by a refused install" }
            $r = Invoke-InstallerIn $shell $installer ($good + @("-DiscardPrevious"))
            if ($r.Code -ne 0) { Fail "$shell -DiscardPrevious did not let the install run" }
            Device-Running (Get-Sha256 $Binary) "$shell -DiscardPrevious"
        }
    } finally {
        Stop-Process -Id $origin.Process.Id -Force -ErrorAction SilentlyContinue
        Remove-TestCa
    }
    Write-Host "::endgroup::"

    Write-Host "::group::Revoked token"
    New-Item -ItemType File -Path (Join-Path $mock "revoke") | Out-Null
    # Started without waiting: it stops again at once.
    Stop-Service -Name $serviceName -Force
    & sc.exe start $serviceName | Out-Null
    Wait-For "the token to go" 20 { -not (Test-Path -LiteralPath (Join-Path $state "token")) }
    Wait-For "the service to stop" 20 { (Get-Service -Name $serviceName).Status -eq "Stopped" }
    # Longer than the restart delay of the recovery actions.
    Start-Sleep -Seconds 15
    if ((Get-Service -Name $serviceName).Status -ne "Stopped") { Fail "the service was started again without a token" }
    $query = (& sc.exe query $serviceName) -join "`n"
    Write-Host $query
    if ($query -notmatch "WIN32_EXIT_CODE\s+:\s+0\s") { Fail "the refused token was not reported as a clean stop" }
    & $bin device-status --state-dir $state | Out-Null
    if ($LASTEXITCODE -ne 1) { Fail "device-status answered with the service stopped" }
    Write-Host "::endgroup::"

    Write-Host "::group::Uninstall"
    Invoke-Installer @("-Uninstall")
    if ($null -ne (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { Fail "the service is still there" }
    if (Test-Path -LiteralPath $programDir) { Fail "the program is still there" }
    if (-not (Test-Path -LiteralPath (Join-Path $state "device.json"))) { Fail "the device identity was not kept" }
    Invoke-Installer @("-Uninstall", "-Purge")
    if (Test-Path -LiteralPath $state) { Fail "-Purge kept the state directory" }
    Write-Host "::endgroup::"
    Write-Host "Windows device smoke test passed"
}
finally {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    & pwsh -NoProfile -File $installer -Uninstall -Purge *> $null
}
