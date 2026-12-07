# One-command installer of the intranet mesh node for Windows.
#
#   install-windows.ps1 -BinaryUrl URL -BinarySha256 HEX
#                       [-WintunUrl URL -WintunSha256 HEX]
#                       [-ProfileUrl URL -ProfileSha256 HEX]
#                       [-Config FILE] [-Address CIDR] [-AllowUnencrypted]
#                       [-AcceptConfirmations] [-DryRun] [-DiscardPrevious]
#   install-windows.ps1 -Uninstall [-Purge]
#
# Run as Administrator. The panel generates the command with the exact URLs
# and SHA-256 values, so every download is checked before it runs. The
# node runs as the Windows service AnixOpsMesh. With a takeover profile the
# script imports the existing installation and only takes it over when this
# build can run the node; if our service fails to start, the takeover is
# rolled back. The node loads wintun.dll from its own folder only: a build
# that can run the node needs -WintunUrl and -WintunSha256 (the release's
# wintun.dll for this architecture). Everything is downloaded, checked and
# run from a folder under %ProgramData%\AnixOps\Mesh that only SYSTEM and
# the administrators can write, never from a user's temporary folder. An
# installation that is already there (running or not) is backed up to
# %ProgramData%\AnixOps\Mesh\previous first and put back if the new one
# does not start. A backup left by an earlier run that could not put
# everything back is never overwritten: the script refuses to run until it
# is dealt with, or -DiscardPrevious is given. See docs/deploy/mesh-node.md.

[CmdletBinding()]
param(
    [string]$BinaryUrl = "",
    [string]$BinarySha256 = "",
    [string]$WintunUrl = "",
    [string]$WintunSha256 = "",
    [string]$ProfileUrl = "",
    [string]$ProfileSha256 = "",
    [string]$Config = "",
    [string]$Address = "",
    [switch]$AllowUnencrypted,
    [switch]$AcceptConfirmations,
    [switch]$DryRun,
    [switch]$DiscardPrevious,
    [switch]$Uninstall,
    [switch]$Purge
)

Set-StrictMode -Version 3
$ErrorActionPreference = "Stop"

$ServiceName = "AnixOpsMesh"
$ProgramDir = Join-Path $env:ProgramFiles "AnixOps\Mesh"
$Bin = Join-Path $ProgramDir "anixops-mesh.exe"
$DataDir = Join-Path $env:ProgramData "AnixOps\Mesh"
$State = Join-Path $DataDir "state"
$ConfigPath = Join-Path $DataDir "mesh.json"
$ProfilePath = Join-Path $DataDir "takeover-profile.json"
$WintunPath = Join-Path $ProgramDir "wintun.dll"
$PreviousDir = Join-Path $DataDir "previous"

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
# configuration holds the network secret and the state holds what a
# rollback starts. Any user may create folders in ProgramData, so one that
# already exists must not be a link and must belong to the administrators,
# the system or the installer service; its access list is then replaced,
# not added to, with inheritance off. The program checks the same before
# it reads or writes its state.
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
# really removed it: it does that once every handle is closed, and a service
# registered again before that gets error 1072. Returns whether it is gone.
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

# Puts back the forwarding, firewall rules and address translation a node
# that died left. The stopped service may hold the host lock for a moment
# while its process exits, so a refusal is retried.
function Restore-Host {
    if (-not (Test-Path $Bin)) { return }
    for ($try = 0; $try -lt 5; $try++) {
        & $Bin restore-host | Out-Null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 2
    }
    Say "warning: host changes could not be restored; run '$Bin restore-host' as administrator"
}

# Undoes the takeover record. Returns whether it is undone; never exits, so
# a caller that has more to put back can go on.
function Invoke-Rollback {
    if ((Test-Path $Bin) -and (Test-Path (Join-Path $State "takeover\takeover.json"))) {
        Say "restoring the programs that were taken over"
        & $Bin rollback --state-dir (Join-Path $State "takeover") --report (Join-Path $State "rollback-report.json") | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Say "warning: the takeover rollback is incomplete; see $State\rollback-report.json"
            return $false
        }
    }
    return $true
}

# How many steps the takeover record holds that no rollback has undone: 0
# when there is no record or it is empty, -1 when it cannot be read (then it
# counts as pending: nothing of it may be rolled back by this run).
function Get-PendingSteps {
    $record = Join-Path $State "takeover\takeover.json"
    if (-not (Test-Path -LiteralPath $record)) { return 0 }
    try {
        $parsed = Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
        $property = $parsed.PSObject.Properties["steps"]
        if ($null -eq $property -or $null -eq $property.Value) { return -1 }
        return @($property.Value).Count
    } catch {
        return -1
    }
}

if ($Uninstall) {
    if (-not (Stop-Ours)) { Say "warning: the service is still marked for deletion; it goes away once the tools that hold it open (services.msc, Event Viewer) are closed" }
    Restore-Host
    if (-not (Invoke-Rollback)) { Fail "the takeover rollback is incomplete; see $State\rollback-report.json, then run the uninstall again" }
    # Only after restore-host and the rollback, which run the program. The
    # device installer's program sits in the device folder below ProgramDir.
    foreach ($file in @($Bin, $WintunPath)) {
        if (Test-Path -LiteralPath $file) {
            try { Remove-Item -Force -LiteralPath $file } catch { Say "warning: could not remove $file ($($_.Exception.Message))" }
        }
    }
    if ((Test-Path -LiteralPath $ProgramDir) -and @(Get-ChildItem -LiteralPath $ProgramDir -Force).Count -eq 0) {
        Remove-Item -Force -LiteralPath $ProgramDir
    }
    if ($Purge) {
        foreach ($path in @($ConfigPath, $ProfilePath)) {
            if (Test-Path -LiteralPath $path) { Remove-Item -Force -LiteralPath $path }
        }
        foreach ($path in @($State, $PreviousDir)) {
            if (Test-Path -LiteralPath $path) { Remove-Item -Recurse -Force -LiteralPath $path }
        }
        Say "removed the service, the program, the configuration and the node state"
    } else {
        Say "removed the service and the program; the configuration, the takeover profile and the node state are kept in $DataDir (-Purge removes them)"
    }
    exit 0
}

if (-not $BinaryUrl -or -not $BinarySha256) { Fail "-BinaryUrl and -BinarySha256 are required" }
if ($ProfileUrl -and -not $ProfileSha256) { Fail "-ProfileSha256 is required with -ProfileUrl" }
if ($WintunUrl -and -not $WintunSha256) { Fail "-WintunSha256 is required with -WintunUrl" }

# What an earlier run could not put back is the only copy of the old program
# and configuration (it holds the network secret): never delete it unasked.
if ((Test-Path -LiteralPath $PreviousDir) -and -not $DryRun -and -not $DiscardPrevious) {
    Fail "$PreviousDir is the backup of an earlier run that could not put everything back; restore what it holds (program, wintun.dll, mesh.json, takeover-profile.json) and remove it, or run again with -DiscardPrevious to delete it"
}

$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -ne "AMD64" -and $arch -ne "ARM64") { Fail "unsupported architecture $arch" }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# The panel's address is https, but a redirect could lead elsewhere; the
# checksum protects the content, this refuses a download that did not end at
# an https address.
function Get-ResponseUri($Response) {
    $base = $Response.BaseResponse
    if ($null -eq $base) { return $null }
    if ($base.PSObject.Properties["ResponseUri"]) { return $base.ResponseUri }
    if ($base.PSObject.Properties["RequestMessage"] -and $null -ne $base.RequestMessage) { return $base.RequestMessage.RequestUri }
    return $null
}
function Get-Download([string]$Url, [string]$Path, [string]$Sha256, [string]$What) {
    if (-not $Url.StartsWith("https://")) { Fail "only https downloads are allowed" }
    $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path -PassThru
    $final = Get-ResponseUri $response
    if ($null -eq $final -or $final.Scheme -ne "https") {
        Remove-Item -Force -LiteralPath $Path -ErrorAction SilentlyContinue
        Fail "the download of $What ended at an address that is not https; refusing it"
    }
    if ((Get-Sha256 $Path) -ne $Sha256.ToLowerInvariant()) { Fail "checksum mismatch for $What" }
}

# Everything is staged under the protected data folder, never in the
# temporary folder of the user who started the script: that folder is open
# to the user's other processes, which could swap a checked program before
# it runs as SYSTEM or put a library beside it. The folder is locked down
# before anything is written to it.
Protect-Directory (Split-Path -Parent $DataDir)
Protect-Directory $DataDir
$work = Join-Path $DataDir ("staging-" + [Guid]::NewGuid().ToString("N"))
Protect-Directory $work

# What is backed up before a file is replaced and put back on failure.
$Managed = @(
    @{ Name = "anixops-mesh.exe"; Path = $Bin },
    @{ Name = "wintun.dll"; Path = $WintunPath },
    @{ Name = "mesh.json"; Path = $ConfigPath },
    @{ Name = "takeover-profile.json"; Path = $ProfilePath }
)
$TookOver = $false

# -Manual registers it without autostart: a service that is not started now
# must not start at the next boot either.
function Register-Service([switch]$Manual) {
    $command = "`"$Bin`" run --config `"$ConfigPath`""
    $startup = if ($Manual) { "Manual" } else { "Automatic" }
    New-Service -Name $ServiceName -DisplayName "AnixOps Mesh" -BinaryPathName $command -StartupType $startup | Out-Null
    # Restarted after a failure, five seconds apart.
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
    # The node reports a failed exit as a service-specific error; without
    # this flag the restart actions above would not apply to it.
    & sc.exe failureflag $ServiceName 1 | Out-Null
}

# The service process: its id (0 when none) and, when it can be read, the
# SHA-256 of its program image.
function Get-ServiceImage {
    $service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($null -eq $service -or $service.ProcessId -eq 0) { return @{ Id = 0; Hash = "" } }
    $hash = ""
    try { $hash = Get-Sha256 (Get-Process -Id $service.ProcessId).Path } catch { }
    return @{ Id = $service.ProcessId; Hash = $hash }
}

# Starts the service; true once it has stayed up with one process id, two
# seconds apart, and that process is the expected program.
function Start-Confirmed([string]$ExpectedSha) {
    try { Start-Service -Name $ServiceName } catch { return $false }
    Start-Sleep -Seconds 3
    if ((Get-Service -Name $ServiceName).Status -ne "Running") { return $false }
    $first = Get-ServiceImage
    Start-Sleep -Seconds 2
    $second = Get-ServiceImage
    if ((Get-Service -Name $ServiceName).Status -ne "Running") { return $false }
    if ($first.Id -eq 0 -or $first.Id -ne $second.Id) { return $false }
    return ($second.Hash -eq $ExpectedSha.ToLowerInvariant())
}

# The files and the service as they were before this run: what was backed
# up is put back, what this run created is removed (the program and
# wintun.dll stay with -KeepProgram, which an unfinished takeover rollback
# needs). -NoStart registers the old service again but never starts it.
# Says what it did; returns whether the previous state is back (and running
# again, if it ran before and -NoStart is not given).
function Restore-Previous([switch]$KeepProgram, [switch]$NoStart) {
    if (-not (Stop-Ours)) { Say "warning: the new service is still marked for deletion" }
    $ok = $true
    foreach ($item in $Managed) {
        $saved = Join-Path $PreviousDir $item.Name
        try {
            if (Test-Path -LiteralPath $saved) { Copy-Retry $saved $item.Path }
            elseif ($KeepProgram -and ($item.Path -eq $Bin -or $item.Path -eq $WintunPath)) { }
            elseif (Test-Path -LiteralPath $item.Path) { Remove-Item -Force -LiteralPath $item.Path }
        } catch {
            $ok = $false
            Say "warning: could not put back $($item.Path) ($($_.Exception.Message))"
        }
    }
    if ($ok -and $HadService) {
        try {
            Register-Service -Manual:$NoStart
            if ($WasRunning -and -not $NoStart -and -not (Start-Confirmed (Get-Sha256 $Bin))) { $ok = $false; Say "warning: the previous service was registered again but does not run" }
        } catch {
            $ok = $false
            Say "warning: could not register the previous service again ($($_.Exception.Message))"
        }
    }
    if ($ok) {
        Remove-Item -Recurse -Force -LiteralPath $PreviousDir -ErrorAction SilentlyContinue
        if (-not $HadInstall) {
            if ((Test-Path -LiteralPath $ProgramDir) -and @(Get-ChildItem -LiteralPath $ProgramDir -Force).Count -eq 0) { Remove-Item -Force -LiteralPath $ProgramDir -ErrorAction SilentlyContinue }
            if ($KeepProgram) { Say "there was no earlier installation: removed the new service and the configuration this run created; the program stays in $ProgramDir" }
            else { Say "there was no earlier installation: removed the new service and the files this run created" }
        }
        elseif ($HadService -and $NoStart) { Say "the previous version and configuration are back; the service was not started and its autostart is off (startup type Manual)" }
        elseif ($HadService -and $WasRunning) { Say "the previous version and configuration are back and running" }
        elseif ($HadService) { Say "the previous version and configuration are back (the service was not running before and was not started)" }
        else { Say "the previous program and configuration are back" }
    } else {
        Say "the previous state could not be restored completely; its files are kept in $PreviousDir"
    }
    return $ok
}

try {
    Say "downloading the program"
    $download = Join-Path $work "anixops-mesh.exe"
    Get-Download $BinaryUrl $download $BinarySha256 "the program"
    $capabilities = & $download capabilities
    if ($LASTEXITCODE -ne 0) { Fail "the downloaded program does not run here" }
    $canRun = ($capabilities -join "`n") -match '"run"'
    $wintunDownload = $null
    if ($WintunUrl) {
        Say "downloading wintun.dll"
        $wintunDownload = Join-Path $work "wintun.dll"
        Get-Download $WintunUrl $wintunDownload $WintunSha256 "wintun.dll"
        # The library must be built for this machine.
        $bytes = [IO.File]::ReadAllBytes($wintunDownload)
        $machine = [BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 0x3C) + 4)
        $wanted = if ($arch -eq "ARM64") { 0xAA64 } else { 0x8664 }
        if ($machine -ne $wanted) { Fail "wintun.dll is not built for $arch" }
    } elseif ($canRun) {
        Fail "-WintunUrl and -WintunSha256 are required: the node needs wintun.dll"
    }

    Protect-Directory $State

    $imported = ""
    if ($ProfileUrl) {
        Say "downloading the takeover profile"
        $profileDownload = Join-Path $work "profile.json"
        Get-Download $ProfileUrl $profileDownload $ProfileSha256 "the takeover profile"
        $importDir = Join-Path $work "imported"
        $importReport = Join-Path $work "import-report.json"
        $importArgs = @("import", "--profile", $profileDownload, "--out-dir", $importDir, "--report", $importReport)
        if ($Address) { $importArgs += @("--address", $Address) }
        if ($AllowUnencrypted) { $importArgs += "--allow-unencrypted" }
        & $download @importArgs | Out-Null
        $status = $LASTEXITCODE
        Copy-Item -Force $importReport (Join-Path $State "import-report.json")
        switch ($status) {
            0 { }
            3 { Say "no existing installation found" }
            5 {
                if (-not $AcceptConfirmations) {
                    Fail "the import needs confirmation; review $State\import-report.json, then rerun with -AcceptConfirmations"
                }
            }
            6 { Fail "this machine cannot be migrated automatically; see $State\import-report.json" }
            default { Fail "the import failed ($status); see $State\import-report.json" }
        }
        if ($status -ne 3) {
            $files = @(Get-ChildItem -Path $importDir -Filter "*.json" -File)
            if ($files.Count -ne 1) { Fail "found $($files.Count) networks on this machine; one node per network is not supported yet" }
            $imported = $files[0].FullName
        }
    }

    if ($Config -and $imported) { Fail "-Config and an imported configuration are both present; give one" }
    $sourceConfig = if ($Config) { $Config } else { $imported }
    if (-not $sourceConfig -and -not (Test-Path $ConfigPath)) { Fail "no configuration: pass -Config or a takeover profile" }
    # The configuration is read from the protected folder from here on, so
    # it cannot change between the checks and the install.
    if ($sourceConfig) {
        $stagedConfig = Join-Path $work "mesh.json"
        Copy-Item -LiteralPath $sourceConfig -Destination $stagedConfig
        $sourceConfig = $stagedConfig
    }

    # The takeover's own checks, before anything is installed: a process it
    # could not put back on rollback refuses the takeover.
    if ($ProfileUrl -and $canRun) {
        $check = Join-Path $work "takeover-check.json"
        & $download takeover --profile $profileDownload --state-dir (Join-Path $State "takeover") --dry-run --report $check | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Copy-Item -Force $check (Join-Path $State "takeover-check.json")
            Fail "the takeover would be refused; see $State\takeover-check.json"
        }
    }

    if ($DryRun) {
        Say "dry run: checks passed; nothing was installed"
        if ($ProfileUrl) {
            & $download takeover --profile $profileDownload --state-dir (Join-Path $State "takeover") --dry-run
        }
        exit 0
    }

    $oldService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $HadService = $null -ne $oldService
    $WasRunning = $HadService -and ($oldService.Status -eq "Running")
    $HadInstall = $HadService -or (Test-Path -LiteralPath $Bin)
    if ($HadService -and -not $canRun) {
        Fail "this build cannot run the node, and the service $ServiceName is installed; it was left as it is"
    }

    # Back up what is about to be replaced: the old program, wintun.dll,
    # configuration and takeover profile, in a protected folder. A backup
    # that is still there was let through by -DiscardPrevious (the check at
    # the start refuses otherwise).
    if (Test-Path -LiteralPath $PreviousDir) { Remove-Item -Recurse -Force -LiteralPath $PreviousDir }
    $HadFiles = $false
    foreach ($item in $Managed) { if (Test-Path -LiteralPath $item.Path) { $HadFiles = $true } }
    if ($HadFiles) {
        Protect-Directory $PreviousDir
        foreach ($item in $Managed) {
            if (Test-Path -LiteralPath $item.Path) { Copy-Item -LiteralPath $item.Path -Destination (Join-Path $PreviousDir $item.Name) }
        }
        if ($HadService) { Say "the node is installed; replacing it (a backup is kept in $PreviousDir until the new one runs)" }
    }

    # The running program and its loaded wintun.dll cannot be overwritten,
    # and a service registered again before the old one is really gone is
    # refused: stop first, then copy.
    if (-not (Stop-Ours)) { Fail "the service $ServiceName is still marked for deletion; close the tools that hold it open (services.msc, Event Viewer) and run again" }
    try {
        New-Item -ItemType Directory -Force -Path $ProgramDir | Out-Null
        Copy-Retry $download $Bin
        if ($wintunDownload) { Copy-Retry $wintunDownload $WintunPath }
        if ($ProfileUrl) { Copy-Item -Force $profileDownload $ProfilePath }
        if ($sourceConfig) { Copy-Item -Force $sourceConfig $ConfigPath }
        # What is installed is what was checked.
        if ((Get-Sha256 $Bin) -ne $BinarySha256.ToLowerInvariant()) { throw "the installed program does not match its checksum" }
        if ($wintunDownload -and (Get-Sha256 $WintunPath) -ne $WintunSha256.ToLowerInvariant()) { throw "the installed wintun.dll does not match its checksum" }
    } catch {
        Say "installing the files failed: $($_.Exception.Message)"
        [void](Restore-Previous)
        Fail "installation failed; the files were not installed"
    }

    if (-not $canRun) {
        Remove-Item -Recurse -Force -LiteralPath $PreviousDir -ErrorAction SilentlyContinue
        Say "installed the program and the configuration; this build cannot run the node yet, so nothing was taken over or started"
        exit 0
    }

    try {
        Register-Service
    } catch {
        Say "registering the service failed: $($_.Exception.Message)"
        [void](Restore-Previous)
        Fail "installation failed; the service could not be registered"
    }

    if ($ProfileUrl) {
        # `takeover` continues the record that is already there and finds
        # nothing new on a machine that was taken over before (exit 0), so
        # it cannot tell this run's takeover from an earlier one. What a
        # failed start may roll back is only what this run added: the record
        # held no pending step before, and holds some afterwards.
        $PendingBefore = Get-PendingSteps
        Say "taking over the existing installation"
        & $Bin takeover --profile $ProfilePath --state-dir (Join-Path $State "takeover") --report (Join-Path $State "takeover-report.json") | Out-Null
        $status = $LASTEXITCODE
        if ($status -ne 0) {
            # The old files and the service definition are put back but the
            # old service is NOT started (part of the takeover is still in
            # place); the program stays when
            # there was none before, since the operator needs it to finish
            # the rollback.
            if ($status -eq 7) {
                [void](Restore-Previous -KeepProgram -NoStart)
                Fail "takeover failed and could not be fully undone: the previous files and service definition were restored, but nothing was started, autostart is off and part of the takeover is still in place; finish the rollback as the report says ($State\takeover-report.json): & '$Bin' rollback --state-dir '$State\takeover' ; then restore autostart and start the service by hand: Set-Service $ServiceName -StartupType Automatic; Start-Service $ServiceName (autostart is off until then, so a reboot does not start the old node next to the unfinished takeover)"
            }
            [void](Restore-Previous)
            Fail "takeover failed or was refused; nothing it changed is left changed; see $State\takeover-report.json"
        }
        $PendingAfter = Get-PendingSteps
        $TookOver = ($PendingBefore -eq 0) -and ($PendingAfter -gt 0)
    }

    if (-not (Start-Confirmed $BinarySha256)) {
        Say "the node did not start"
        if (-not (Stop-Ours)) { Say "warning: the new service is still marked for deletion" }
        # Only a takeover this run added is undone, and before the program is
        # replaced by the previous one. A rollback that fails is reported at
        # the end; the previous state is put back all the same.
        $rollbackOk = $true
        if ($TookOver) { $rollbackOk = Invoke-Rollback }
        $note = ""
        if (-not $rollbackOk) { $note = " The takeover rollback is incomplete: see $State\rollback-report.json, then run: & '$Bin' rollback --state-dir '$State\takeover'" }
        elseif ($ProfileUrl -and -not $TookOver) { $note = " The earlier takeover was kept: it was not made by this run, so it was not rolled back." }
        if ($rollbackOk) { $restored = Restore-Previous } else { $restored = Restore-Previous -KeepProgram }
        if ($restored -and $HadInstall) { Fail "installation failed: the new version did not start; the previous version was restored (see the AnixOpsMesh service in the event log).$note" }
        if ($restored) { Fail "installation failed: the node did not start and its service was removed (see the AnixOpsMesh service in the event log).$note" }
        Fail "installation failed: the node did not start, and the previous state could not be restored completely.$note"
    }
    Remove-Item -Recurse -Force -LiteralPath $PreviousDir -ErrorAction SilentlyContinue
    Say "installed and running"
}
finally {
    Remove-Item -Recurse -Force -Path $work -ErrorAction SilentlyContinue
}
