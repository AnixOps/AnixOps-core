# Installer of the mesh device without the Agent for Windows
# (docs/deploy/mesh-device.md).
#
#   install-device-windows.ps1 (-BinaryUrl URL | -BinaryFile FILE) -BinarySha256 HEX
#                              (-WintunUrl URL | -WintunFile FILE) -WintunSha256 HEX
#                              -Control URL [-TokenFile FILE]
#                              [-Latency CODE=MS,...] [-CaFile FILE] [-DiscardPrevious]
#   install-device-windows.ps1 -Uninstall [-Purge]
#
# Places the program and wintun.dll, enrolls the device with the one-time
# credential and starts it as the Windows service AnixOpsMeshDevice
# (LocalSystem). The credential is read from -TokenFile, or asked for on
# the console; it never goes on a command line. A device already enrolled
# (its state directory holds a token) is not enrolled again: the program is
# replaced and the service restarted. -Uninstall stops and deletes the
# service and removes the program, and keeps the state directory (the
# device identity) unless -Purge is given. Run as Administrator.
#
# Everything is downloaded, checked and run from a folder under
# %ProgramData%\AnixOps\Mesh that only SYSTEM and the administrators can
# write, never from a user's temporary folder. A program that is already
# installed is backed up to %ProgramData%\AnixOps\Mesh\previous-device
# first and put back, with its service, if the new one does not start. A
# backup left by an earlier run that could not put everything back is never
# overwritten: the script refuses to run until it is dealt with, or
# -DiscardPrevious is given.

[CmdletBinding()]
param(
    [string]$BinaryUrl = "",
    [string]$BinaryFile = "",
    [string]$BinarySha256 = "",
    [string]$WintunUrl = "",
    [string]$WintunFile = "",
    [string]$WintunSha256 = "",
    [string]$Control = "",
    [string]$TokenFile = "",
    [string[]]$Latency = @(),
    [string]$CaFile = "",
    [switch]$DiscardPrevious,
    [switch]$Uninstall,
    [switch]$Purge
)

Set-StrictMode -Version 3
$ErrorActionPreference = "Stop"

$ServiceName = "AnixOpsMeshDevice"
$ProgramDir = Join-Path $env:ProgramFiles "AnixOps\Mesh\device"
$Bin = Join-Path $ProgramDir "anixops-mesh.exe"
$DataDir = Join-Path $env:ProgramData "AnixOps\Mesh"
$State = Join-Path $DataDir "device"
$CaPath = Join-Path $DataDir "device-control-ca.pem"
$WintunPath = Join-Path $ProgramDir "wintun.dll"
$PreviousDir = Join-Path $DataDir "previous-device"

function Fail([string]$Message) {
    Write-Error "anixops-mesh: $Message" -ErrorAction Continue
    exit 1
}

function Say([string]$Message) {
    Write-Host "anixops-mesh: $Message"
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail "run as Administrator"
}

# Owned by the administrators and open to them and the system only: the
# state holds the device token, the network secrets and keys. Any user may
# create folders in ProgramData, so one that already exists must not be a
# link and must belong to the administrators, the system or the installer
# service; its access list is then replaced, not added to, with
# inheritance off. The program checks the same before it reads or writes
# its state (the same rules as install-windows.ps1).
$TrustedOwners = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
function Protect-Directory([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail "$Path is a link or junction; remove it and run again" }
        if (-not $item.PSIsContainer) { Fail "$Path is not a directory" }
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($TrustedOwners -notcontains $owner) { Fail "$Path belongs to $owner, not to the administrators or the system; remove it and run again" }
    } else {
        # Fails if someone creates it in between.
        New-Item -ItemType Directory -Path $Path | Out-Null
    }
    $admins = New-Object Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $system = New-Object Security.Principal.SecurityIdentifier("S-1-5-18")
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($system, $admins)) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

# Stops and deletes our service and waits until the service manager has
# really removed it (it does that once every handle is closed; a service
# registered again before that gets error 1072). Returns whether it is gone.
function Stop-Ours {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
        for ($i = 0; $i -lt 60 -and $null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue); $i++) {
            Start-Sleep -Milliseconds 500
        }
    }
    return ($null -eq (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue))
}

# A file just released by a process that is still exiting can stay locked
# for a moment.
function Copy-Retry([string]$From, [string]$To) {
    for ($i = 0; ; $i++) {
        try {
            Copy-Item -Force -LiteralPath $From -Destination $To
            return
        } catch {
            if ($i -ge 9) { throw }
            Start-Sleep -Seconds 1
        }
    }
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

# Puts back the forwarding, firewall rules and address translation a device
# that died left. The stopped service may hold the host lock for a moment
# while its process exits, so a refusal is retried.
function Restore-Host {
    if (-not (Test-Path -LiteralPath $Bin)) { return }
    for ($try = 0; $try -lt 5; $try++) {
        & $Bin restore-host | Out-Null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 2
    }
    Say "warning: host changes could not be restored; run '$Bin restore-host' as administrator"
}

if ($Uninstall) {
    if (-not (Stop-Ours)) { Say "warning: the service is still marked for deletion; it goes away once the tools that hold it open (services.msc, Event Viewer) are closed" }
    Restore-Host
    if (Test-Path -LiteralPath $ProgramDir) { Remove-Item -Recurse -Force -LiteralPath $ProgramDir }
    if ($Purge) {
        if (Test-Path -LiteralPath $State) { Remove-Item -Recurse -Force -LiteralPath $State }
        if (Test-Path -LiteralPath $PreviousDir) { Remove-Item -Recurse -Force -LiteralPath $PreviousDir }
        if (Test-Path -LiteralPath $CaPath) { Remove-Item -Force -LiteralPath $CaPath }
        Say "removed the service, the program and the device state; revoke the device in the panel"
    } else {
        Say "removed the service and the program; the device identity is kept in $State (-Purge removes it)"
    }
    exit 0
}

if (-not $BinarySha256 -or (-not $BinaryUrl -and -not $BinaryFile)) { Fail "-BinaryUrl or -BinaryFile, and -BinarySha256, are required" }
if ($BinaryUrl -and $BinaryFile) { Fail "give -BinaryUrl or -BinaryFile, not both" }
if (-not $WintunSha256 -or (-not $WintunUrl -and -not $WintunFile)) { Fail "-WintunUrl or -WintunFile, and -WintunSha256, are required: the networks need wintun.dll" }
if ($WintunUrl -and $WintunFile) { Fail "give -WintunUrl or -WintunFile, not both" }
foreach ($entry in $Latency) {
    if ($entry -notmatch '^[A-Za-z0-9.-]+=[0-9.]+$') { Fail "-Latency takes CODE=MS" }
}

# What an earlier run could not put back is the only copy of the old
# program: never delete it unasked.
if ((Test-Path -LiteralPath $PreviousDir) -and -not $DiscardPrevious) {
    Fail "$PreviousDir is the backup of an earlier run that could not put everything back; restore what it holds (program, wintun.dll) and remove it, or run again with -DiscardPrevious to delete it"
}

$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -ne "AMD64" -and $arch -ne "ARM64") { Fail "unsupported architecture $arch" }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# A redirect could lead away from https; the checksum protects the content,
# this refuses a download that did not end at an https address.
function Get-ResponseUri($Response) {
    $base = $Response.BaseResponse
    if ($null -eq $base) { return $null }
    if ($base.PSObject.Properties["ResponseUri"]) { return $base.ResponseUri }
    if ($base.PSObject.Properties["RequestMessage"] -and $null -ne $base.RequestMessage) { return $base.RequestMessage.RequestUri }
    return $null
}
# -File inputs are copied into the protected folder first and checked there,
# so what was checked is what runs.
function Get-Checked([string]$Url, [string]$File, [string]$Path, [string]$Sha256, [string]$What) {
    if ($Url) {
        if (-not $Url.StartsWith("https://")) { Fail "only https downloads are allowed" }
        Say "downloading $What"
        $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path -PassThru
        $final = Get-ResponseUri $response
        if ($null -eq $final -or $final.Scheme -ne "https") {
            Remove-Item -Force -LiteralPath $Path -ErrorAction SilentlyContinue
            Fail "the download of $What ended at an address that is not https; refusing it"
        }
    } else {
        Copy-Item -LiteralPath $File -Destination $Path
    }
    if ((Get-Sha256 $Path) -ne $Sha256.ToLowerInvariant()) { Fail "checksum mismatch for $What" }
}

# Staged under the protected data folder, never in the temporary folder of
# the user who started the script (open to that user's other processes,
# which could swap a checked program before it runs as SYSTEM or put a
# library beside it). The folder is locked down before anything is written.
Protect-Directory (Split-Path -Parent $DataDir)
Protect-Directory $DataDir
$work = Join-Path $DataDir ("staging-" + [Guid]::NewGuid().ToString("N"))
Protect-Directory $work

$Managed = @(
    @{ Name = "anixops-mesh.exe"; Path = $Bin },
    @{ Name = "wintun.dll"; Path = $WintunPath }
)

function Register-Service {
    $command = "`"$Bin`" device --state-dir `"$State`""
    New-Service -Name $ServiceName -DisplayName "AnixOps Mesh Device" -BinaryPathName $command -StartupType Automatic | Out-Null
    # Restarted after a failure, five seconds apart. The program reports a
    # refused token (exit code 8) as a clean stop, so it is not restarted
    # until the device is enrolled again.
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "setting the recovery actions failed ($LASTEXITCODE)" }
    & sc.exe failureflag $ServiceName 1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "setting the failure flag failed ($LASTEXITCODE)" }
}

# Starts the service; true once it answers on its status pipe.
function Start-Confirmed {
    try { Start-Service -Name $ServiceName } catch { }
    for ($i = 0; $i -lt 10; $i++) {
        & $Bin device-status --state-dir $State | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

# The program, wintun.dll and the service as they were before this run, or
# only the removal of the new service when there was nothing before (the
# enrolment is kept either way). Says what it did; returns whether that
# state is back (and running again, if it ran before).
function Restore-Previous {
    if (-not (Stop-Ours)) { Say "warning: the new service is still marked for deletion" }
    $ok = $true
    foreach ($item in $Managed) {
        $saved = Join-Path $PreviousDir $item.Name
        try {
            if (Test-Path -LiteralPath $saved) { Copy-Retry $saved $item.Path }
            elseif (Test-Path -LiteralPath $item.Path) { Remove-Item -Force -LiteralPath $item.Path }
        } catch {
            $ok = $false
            Say "warning: could not put back $($item.Path) ($($_.Exception.Message))"
        }
    }
    if ($ok -and $HadService) {
        try {
            Register-Service
            if ($WasRunning -and -not (Start-Confirmed)) { $ok = $false; Say "warning: the previous service was registered again but does not answer" }
        } catch {
            $ok = $false
            Say "warning: could not register the previous service again ($($_.Exception.Message))"
        }
    }
    if ($ok) {
        Remove-Item -Recurse -Force -LiteralPath $PreviousDir -ErrorAction SilentlyContinue
        if (-not $HadInstall) {
            if ((Test-Path -LiteralPath $ProgramDir) -and @(Get-ChildItem -LiteralPath $ProgramDir -Force).Count -eq 0) { Remove-Item -Force -LiteralPath $ProgramDir -ErrorAction SilentlyContinue }
            Say "there was no earlier installation: removed the new service, the program and wintun.dll this run created; the enrolment is kept"
        }
        elseif ($HadService -and $WasRunning) { Say "the previous program is back and running" }
        elseif ($HadService) { Say "the previous program is back (the service was not running before and was not started)" }
        else { Say "the previous program is back" }
    } else {
        Say "the previous state could not be restored completely; its files are kept in $PreviousDir"
    }
    return $ok
}

try {
    # The program runs from a folder of its own with wintun.dll beside it:
    # it loads the library from its own folder only.
    $stage = Join-Path $work "program"
    New-Item -ItemType Directory -Path $stage | Out-Null
    $download = Join-Path $stage "anixops-mesh.exe"
    Get-Checked $BinaryUrl $BinaryFile $download $BinarySha256 "the program"
    $wintun = Join-Path $stage "wintun.dll"
    Get-Checked $WintunUrl $WintunFile $wintun $WintunSha256 "wintun.dll"
    # The library must be built for this machine.
    $bytes = [IO.File]::ReadAllBytes($wintun)
    $machine = [BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 0x3C) + 4)
    $wanted = if ($arch -eq "ARM64") { 0xAA64 } else { 0x8664 }
    if ($machine -ne $wanted) { Fail "wintun.dll is not built for $arch" }

    $capabilities = (& $download capabilities) -join "`n"
    if ($LASTEXITCODE -ne 0) { Fail "the program does not run here" }
    foreach ($command in @("enroll", "device", "device-status")) {
        if ($capabilities -notmatch ('"' + $command + '"')) { Fail "this build has no $command command" }
    }

    Protect-Directory $State

    $enrolled = (Test-Path -LiteralPath (Join-Path $State "token")) -and (Test-Path -LiteralPath (Join-Path $State "device.json"))
    if (-not $enrolled) {
        if (-not $Control) { Fail "-Control is required to enroll" }
        # The credential goes to a file in the protected state directory
        # and is removed right after the enrolment.
        $credential = Join-Path $State "enroll-credential.tmp"
        if ($TokenFile) {
            Copy-Item -Force -LiteralPath $TokenFile -Destination $credential
        } else {
            $secure = Read-Host -AsSecureString "One-time credential"
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
            $chars = $null
            $octets = $null
            try {
                # Copied as characters and bytes that are cleared again, not
                # as a string that stays in memory until it is collected.
                $chars = New-Object 'char[]' $secure.Length
                for ($i = 0; $i -lt $chars.Length; $i++) {
                    $chars[$i] = [char]([Runtime.InteropServices.Marshal]::ReadInt16($bstr, 2 * $i) -band 0xFFFF)
                }
                $octets = [Text.Encoding]::UTF8.GetBytes($chars)
                [IO.File]::WriteAllBytes($credential, $octets)
            } finally {
                if ($null -ne $chars) { [Array]::Clear($chars, 0, $chars.Length) }
                if ($null -ne $octets) { [Array]::Clear($octets, 0, $octets.Length) }
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                $secure.Dispose()
            }
        }
        $enrollArgs = @("enroll", "--control", $Control, "--token-file", $credential, "--state-dir", $State)
        foreach ($entry in $Latency) { $enrollArgs += @("--latency", $entry) }
        if ($CaFile) {
            # Kept beside the state: the device trusts only this file from now on.
            Copy-Item -Force -LiteralPath $CaFile -Destination $CaPath
            $enrollArgs += @("--ca-file", $CaPath)
        }
        Say "enrolling the device"
        try {
            & $download @enrollArgs | Out-Null
            $status = $LASTEXITCODE
        } finally {
            Remove-Item -Force -LiteralPath $credential -ErrorAction SilentlyContinue
        }
        switch ($status) {
            0 { }
            8 { Fail "the panel refused the credential; ask the administrator for a new one" }
            9 { Fail "the panel could not be reached or answered wrongly; run again within 10 minutes with the same credential" }
            default { Fail "enrolment failed ($status)" }
        }
    } else {
        Say "the device is already enrolled; replacing the program"
    }

    $oldService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $HadService = $null -ne $oldService
    $WasRunning = $HadService -and ($oldService.Status -eq "Running")
    $HadInstall = $HadService -or (Test-Path -LiteralPath $Bin)

    # Back up the program and wintun.dll that are about to be replaced, in a
    # protected folder. A backup that is still there was let through by
    # -DiscardPrevious (the check at the start refuses otherwise).
    if (Test-Path -LiteralPath $PreviousDir) { Remove-Item -Recurse -Force -LiteralPath $PreviousDir }
    if ($HadInstall) {
        Protect-Directory $PreviousDir
        foreach ($item in $Managed) {
            if (Test-Path -LiteralPath $item.Path) { Copy-Item -LiteralPath $item.Path -Destination (Join-Path $PreviousDir $item.Name) }
        }
    }

    # The running program and its loaded wintun.dll cannot be overwritten:
    # stop first (and wait for the service to be gone), then copy.
    if (-not (Stop-Ours)) { Fail "the service $ServiceName is still marked for deletion; close the tools that hold it open (services.msc, Event Viewer) and run again" }
    try {
        New-Item -ItemType Directory -Force -Path $ProgramDir | Out-Null
        Copy-Retry $download $Bin
        Copy-Retry $wintun $WintunPath
        # What is installed is what was checked.
        if ((Get-Sha256 $Bin) -ne $BinarySha256.ToLowerInvariant()) { throw "the installed program does not match its checksum" }
        if ((Get-Sha256 $WintunPath) -ne $WintunSha256.ToLowerInvariant()) { throw "the installed wintun.dll does not match its checksum" }
        Register-Service
    } catch {
        Say "installing failed: $($_.Exception.Message)"
        [void](Restore-Previous)
        Fail "installation failed; see above for what was put back"
    }

    if (-not (Start-Confirmed)) {
        Say "the device did not start"
        $restored = Restore-Previous
        if ($restored -and $HadInstall) { Fail "the new program did not start or its status pipe is held by another program; the previous program was restored; see $State\device.log" }
        if ($restored) { Fail "the device did not start or its status pipe is held by another program; the new service was removed; see $State\device.log (the enrolment is kept; run again to retry)" }
        Fail "the device did not start, and the previous state could not be restored completely; see $State\device.log"
    }
    Remove-Item -Recurse -Force -LiteralPath $PreviousDir -ErrorAction SilentlyContinue
    Say "installed and running"
}
finally {
    Remove-Item -Recurse -Force -Path $work -ErrorAction SilentlyContinue
}
