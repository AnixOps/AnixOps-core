# Runs install-windows.ps1 (the full node) for real on a Windows runner, under
# PowerShell 7 and under Windows PowerShell 5.1, with a stand-in program
# (mesh-installer-standin.cs: the real build is not listed as runnable yet)
# that is downloaded over https from a local origin with a private CA
# (mesh-installer-origin.py). Checks that
#   - the first install registers and starts AnixOpsMesh with wintun.dll
#     beside the program, leaves no staging folder and no backup;
#   - installing again over the RUNNING node with a build of other bytes
#     succeeds: the new program runs, the configuration is the new one;
#   - a checksum mismatch (program or wintun.dll) stops before any change to
#     the installation: same service process, program and configuration;
#   - a download redirected to http is refused with no change;
#   - a new build that does not start is replaced by the previous program,
#     wintun.dll and configuration, and the old service runs again;
#     on a fresh install the new service is removed;
#   - -Uninstall removes the service, the program and the host change
#     (restore-host ran) and keeps the configuration, -Purge removes that;
#   - a fresh install that fails to start removes the files this run
#     created (program, wintun.dll, configuration) and keeps what was there;
#   - a backup left in `previous` makes the installer refuse, with no
#     change, unless -DiscardPrevious is given;
#   - takeover (the stand-in writes takeover.json like the real program):
#     a fresh install with a profile whose node does not start rolls the
#     takeover back once; on a machine that was already taken over the
#     rollback is NOT called, the record is unchanged and the old node runs
#     again; a rollback that fails does not stop the restore of the old
#     node and is reported (the program stays when there was none before).
# Runs as Administrator.
#
#   mesh-node-installer-test-windows.ps1 -Wintun DLL -Work DIR
#
# DIR\certs holds the output of mesh-device-certs.sh.

param(
    [Parameter(Mandatory = $true)][string]$Wintun,
    [Parameter(Mandatory = $true)][string]$Work
)

Set-StrictMode -Version 3
$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$installer = Join-Path $root "apps\mesh-node\install\install-windows.ps1"
$serviceName = "AnixOpsMesh"
$dataDir = Join-Path $env:ProgramData "AnixOps\Mesh"
$programDir = Join-Path $env:ProgramFiles "AnixOps\Mesh"
$bin = Join-Path $programDir "anixops-mesh.exe"
$wintunInstalled = Join-Path $programDir "wintun.dll"
$configInstalled = Join-Path $dataDir "mesh.json"
$previous = Join-Path $dataDir "previous"
$certs = Join-Path $Work "certs"
$www = Join-Path $Work "www"
$configs = Join-Path $Work "configs"
$StandInDir = "C:\Users\Public\anixops-standin"

function Fail([string]$Message) {
    Write-Host "::error::$Message"
    $log = Join-Path $StandInDir "events.log"
    if (Test-Path -LiteralPath $log) { Get-Content -Tail 30 -LiteralPath $log }
    throw $Message
}
. (Join-Path $PSScriptRoot "mesh-installer-test-lib.ps1")

function Service-Status { $s = Get-Service -Name $serviceName -ErrorAction SilentlyContinue; if ($null -eq $s) { return "absent" } else { return [string]$s.Status } }
function Config-Text { if (Test-Path -LiteralPath $configInstalled) { return (Get-Content -Raw -LiteralPath $configInstalled) } else { return $null } }

function Install-Args([string]$Name, [string]$Sha, [string]$Config, [string]$Base = $script:origin.Url, [string]$WintunSha = $script:wintunSha) {
    $list = @("-BinaryUrl", "$Base/$Name", "-BinarySha256", $Sha, "-WintunUrl", "$Base/wintun.dll", "-WintunSha256", $WintunSha)
    if ($Config) { $list += @("-Config", $Config) }
    return $list
}

function Events-Text { $log = Join-Path $StandInDir "events.log"; if (Test-Path -LiteralPath $log) { return (Get-Content -Raw -LiteralPath $log) } else { return "" } }
# How many times the stand-in logged this exact call (any build) since the log was cleared.
function Events-Count([string]$Call) { return ([regex]::Matches((Events-Text), "(?m)^\S+ " + [regex]::Escape($Call) + "\r?$")).Count }
function Clear-Events { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $StandInDir "events.log") }
$recordPath = Join-Path $dataDir "state\takeover\takeover.json"
function Profile-Args([string]$Name, [string]$Sha) {
    return (Install-Args $Name $Sha $null) + @("-ProfileUrl", "$($script:origin.Url)/profile.json", "-ProfileSha256", $script:profileSha)
}
function Clean-Slate {
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $StandInDir "rollback-fails"), (Join-Path $StandInDir "takeover-fails")
    [void](Invoke-InstallerIn $shell $installer @("-Uninstall", "-Purge"))
    Assert-Clean
    Clear-Events
}

function Assert-Clean {
    if ((Service-Status) -ne "absent") { Fail "the service is still there" }
    if (Test-Path -LiteralPath $bin) { Fail "the program is still there" }
    Assert-NoStaging $dataDir
}

# The installed node: program, wintun.dll, configuration and a running service.
function Assert-Running([string]$Hash, [string]$ConfigText, [string]$Case) {
    if ((Service-Status) -ne "Running") { Fail "${Case}: the service is not running" }
    if ((Get-Sha256 $bin) -ne $Hash) { Fail "${Case}: the installed program is not the expected build" }
    if ((Get-Sha256 $wintunInstalled) -ne $script:wintunSha) { Fail "${Case}: wintun.dll is not the checked one" }
    if ((Config-Text) -ne $ConfigText) { Fail "${Case}: the configuration is not the expected one" }
    $process = Get-ServiceProcess $serviceName
    if ($null -eq $process -or $process.Hash -ne $Hash) { Fail "${Case}: the running process is not the expected build" }
    if (Test-Path -LiteralPath $previous) { Fail "${Case}: the backup was left behind" }
    Assert-NoStaging $dataDir
}

New-Item -ItemType Directory -Force -Path $www, $configs | Out-Null
if (-not (Test-Path -LiteralPath (Join-Path $certs "leaf.pem"))) { Fail "no certificates in $certs" }

New-StandIn (Join-Path $www "a.exe")
New-StandIn (Join-Path $www "b.exe") @("BUILD_B")
New-StandIn (Join-Path $www "broken.exe") @("BROKEN")
Copy-Item -LiteralPath $Wintun -Destination (Join-Path $www "wintun.dll")
$shaA = Get-Sha256 (Join-Path $www "a.exe")
$shaB = Get-Sha256 (Join-Path $www "b.exe")
$shaBroken = Get-Sha256 (Join-Path $www "broken.exe")
$script:wintunSha = Get-Sha256 (Join-Path $www "wintun.dll")
if ($shaA -eq $shaB -or $shaA -eq $shaBroken -or $shaB -eq $shaBroken) { Fail "the stand-in builds do not differ" }

$config1 = Join-Path $configs "one.json"
$config2 = Join-Path $configs "two.json"
$config3 = Join-Path $configs "three.json"
[IO.File]::WriteAllText($config1, '{"config_version":1,"name":"one"}')
[IO.File]::WriteAllText($config2, '{"config_version":1,"name":"two"}')
[IO.File]::WriteAllText($config3, '{"config_version":1,"name":"three"}')
[IO.File]::WriteAllText((Join-Path $www "profile.json"), '{"profile":"standin"}')
$script:profileSha = Get-Sha256 (Join-Path $www "profile.json")
$textImported = '{"config_version":1,"name":"imported"}'
$text1 = Get-Content -Raw -LiteralPath $config1
$text2 = Get-Content -Raw -LiteralPath $config2

Add-TestCa (Join-Path $certs "ca.pem")
$script:origin = Start-Origin $www $certs
$httpsBase = $script:origin.Url
try {
    foreach ($shell in @("pwsh", "powershell")) {
        Write-Host "::group::Node installer under $shell"
        # A clean start, and the stand-in's own record.
        [void](Invoke-InstallerIn $shell $installer @("-Uninstall", "-Purge"))
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StandInDir
        New-Item -ItemType Directory -Force -Path $StandInDir | Out-Null
        Assert-Clean

        # 1. The first install.
        $r = Invoke-InstallerIn $shell $installer (Install-Args "a.exe" $shaA $config1)
        if ($r.Code -ne 0) { Fail "$shell first install failed" }
        Assert-Running $shaA $text1 "$shell first install"
        if ((Get-Content -Raw -LiteralPath (Join-Path $StandInDir "events.log")) -notmatch "a run loaded-wintun=True") { Fail "the node did not load wintun.dll from its folder" }
        $pidA = (Get-ServiceProcess $serviceName).Id
        # Open to SYSTEM and the administrators only, nothing inherited.
        $acl = Get-Acl -LiteralPath $dataDir
        if (-not $acl.AreAccessRulesProtected) { Fail "the data folder inherits entries" }
        foreach ($rule in $acl.Access) {
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if (@("S-1-5-18", "S-1-5-32-544") -notcontains $sid) { Fail "the data folder is open to $sid" }
        }

        # 2. Install again over the running node: other bytes, new configuration.
        $r = Invoke-InstallerIn $shell $installer (Install-Args "b.exe" $shaB $config2)
        if ($r.Code -ne 0) { Fail "$shell upgrade over the running node failed" }
        Assert-Running $shaB $text2 "$shell upgrade"
        if ((Get-ServiceProcess $serviceName).Id -eq $pidA) { Fail "the old process is still the service" }

        # 3. Checksum mismatches change nothing.
        $pidB = (Get-ServiceProcess $serviceName).Id
        foreach ($case in @(
                @{ Name = "program"; Args = (Install-Args "a.exe" $shaB $config1) },
                @{ Name = "wintun.dll"; Args = (Install-Args "a.exe" $shaA $config1 $httpsBase $shaA) })) {
            $r = Invoke-InstallerIn $shell $installer $case.Args
            if ($r.Code -eq 0) { Fail "$shell a $($case.Name) checksum mismatch was accepted" }
            if ($r.Output -notmatch "checksum mismatch") { Fail "$shell no checksum message for the $($case.Name)" }
            Assert-Running $shaB $text2 "$shell mismatch ($($case.Name))"
            if ((Get-ServiceProcess $serviceName).Id -ne $pidB) { Fail "$shell the service was restarted by a refused install" }
        }

        # 4. A redirect to http is refused.
        $r = Invoke-InstallerIn $shell $installer (Install-Args "redirect-http/a.exe" $shaA $config1)
        if ($r.Code -eq 0) { Fail "$shell a download redirected to http was accepted" }
        Assert-Running $shaB $text2 "$shell http redirect"
        if ((Get-ServiceProcess $serviceName).Id -ne $pidB) { Fail "$shell the service was restarted by a refused install" }

        # 5. A new build that does not start: the previous version is back.
        $r = Invoke-InstallerIn $shell $installer (Install-Args "broken.exe" $shaBroken $config3)
        if ($r.Code -eq 0) { Fail "$shell a build that does not start was reported as installed" }
        if ($r.Output -notmatch "previous version was restored") { Fail "$shell the failure did not say the previous version was restored" }
        Assert-Running $shaB $text2 "$shell start failure"
        $query = (& sc.exe qc $serviceName) -join "`n"
        if ($query -notmatch [regex]::Escape($bin)) { Fail "$shell the restored service does not point at the program" }

        # 6. Uninstall: service, program and the host change are gone.
        if (-not (Test-Path -LiteralPath (Join-Path $StandInDir "host-changed"))) { Fail "$shell the node left no host change to remove" }
        $r = Invoke-InstallerIn $shell $installer @("-Uninstall")
        if ($r.Code -ne 0) { Fail "$shell uninstall failed" }
        Assert-Clean
        if (Test-Path -LiteralPath $wintunInstalled) { Fail "$shell wintun.dll is still there" }
        if (Test-Path -LiteralPath (Join-Path $StandInDir "host-changed")) { Fail "$shell the host change was not removed (restore-host did not run)" }
        if (-not (Test-Path -LiteralPath $configInstalled)) { Fail "$shell uninstall removed the configuration" }
        if ((Get-Content -Raw -LiteralPath (Join-Path $StandInDir "events.log")) -notmatch "restore-host") { Fail "$shell restore-host was not called" }

        # 7. A fresh install whose node does not start leaves no service and
        #    none of the files it created; what was there before (the
        #    configuration kept by the uninstall above) is back as it was.
        $r = Invoke-InstallerIn $shell $installer (Install-Args "broken.exe" $shaBroken $config3)
        if ($r.Code -eq 0) { Fail "$shell a fresh build that does not start was reported as installed" }
        if ((Service-Status) -ne "absent") { Fail "$shell the failed fresh install left a service" }
        Assert-Clean
        if (Test-Path -LiteralPath $wintunInstalled) { Fail "$shell the failed fresh install left wintun.dll" }
        if (Test-Path -LiteralPath $previous) { Fail "$shell the failed fresh install left a backup" }
        if ((Config-Text) -ne $text2) { Fail "$shell the failed fresh install changed the configuration that was there" }

        # 7b. A backup left by an earlier run is never deleted unasked.
        New-Item -ItemType Directory -Force -Path $previous | Out-Null
        [IO.File]::WriteAllText((Join-Path $previous "keep.txt"), "the only copy")
        $r = Invoke-InstallerIn $shell $installer (Install-Args "a.exe" $shaA $config1)
        if ($r.Code -eq 0) { Fail "$shell the installer ran over a backup left by an earlier run" }
        if ($r.Output -notmatch "DiscardPrevious") { Fail "$shell the refusal does not name -DiscardPrevious" }
        if (-not (Test-Path -LiteralPath (Join-Path $previous "keep.txt"))) { Fail "$shell the refused install deleted the backup" }
        Assert-Clean
        if ((Config-Text) -ne $text2) { Fail "$shell the refused install changed the configuration" }
        $r = Invoke-InstallerIn $shell $installer ((Install-Args "a.exe" $shaA $config1) + @("-DiscardPrevious"))
        if ($r.Code -ne 0) { Fail "$shell -DiscardPrevious did not let the install run" }
        Assert-Running $shaA $text1 "$shell -DiscardPrevious"

        # 8. Takeover. (a) A fresh install with a profile whose node does not
        #    start: the takeover this run made is rolled back, once.
        Clean-Slate
        $r = Invoke-InstallerIn $shell $installer (Profile-Args "broken.exe" $shaBroken)
        if ($r.Code -eq 0) { Fail "$shell takeover (a): a build that does not start was reported as installed" }
        if ((Events-Count "takeover") -ne 1) { Fail "$shell takeover (a): takeover did not run once" }
        if ((Events-Count "rollback") -ne 1) { Fail "$shell takeover (a): rollback was called $(Events-Count 'rollback') times, not once" }
        if ((Get-Content -Raw -LiteralPath $recordPath) -notmatch '"steps": \[\]') { Fail "$shell takeover (a): the record still holds steps" }
        Assert-Clean
        if (Test-Path -LiteralPath $wintunInstalled) { Fail "$shell takeover (a): wintun.dll was left" }
        if (Test-Path -LiteralPath $configInstalled) { Fail "$shell takeover (a): the configuration this run created was left" }

        #    (b) Already taken over: a reinstall with the profile whose node
        #    does not start must not undo that takeover.
        Clean-Slate
        $r = Invoke-InstallerIn $shell $installer (Profile-Args "a.exe" $shaA)
        if ($r.Code -ne 0) { Fail "$shell takeover (b): the first install with a profile failed" }
        Assert-Running $shaA $textImported "$shell takeover (b) first install"
        if ((Events-Count "takeover") -ne 1) { Fail "$shell takeover (b): takeover did not run once" }
        $recordBefore = Get-Sha256 $recordPath
        if ((Get-Content -Raw -LiteralPath $recordPath) -notmatch '"kind": "standin"') { Fail "$shell takeover (b): the record holds no step" }
        Clear-Events
        $r = Invoke-InstallerIn $shell $installer (Profile-Args "broken.exe" $shaBroken)
        if ($r.Code -eq 0) { Fail "$shell takeover (b): a build that does not start was reported as installed" }
        if ((Events-Count "rollback") -ne 0) { Fail "$shell takeover (b): rollback was called over a takeover this run did not make" }
        if ($r.Output -notmatch "earlier takeover was kept") { Fail "$shell takeover (b): the failure does not say the earlier takeover was kept" }
        if ($r.Output -notmatch "previous version was restored") { Fail "$shell takeover (b): the failure did not say the previous version was restored" }
        if ((Get-Sha256 $recordPath) -ne $recordBefore) { Fail "$shell takeover (b): the takeover record changed" }
        Assert-Running $shaA $textImported "$shell takeover (b) after the failure"

        #    (c) A rollback that fails does not stop the restore of the old
        #    node, and is reported.
        Clean-Slate
        $r = Invoke-InstallerIn $shell $installer (Install-Args "a.exe" $shaA $config1)
        if ($r.Code -ne 0) { Fail "$shell takeover (c): the first install failed" }
        Clear-Events
        [IO.File]::WriteAllText((Join-Path $StandInDir "rollback-fails"), "")
        $r = Invoke-InstallerIn $shell $installer (Profile-Args "broken.exe" $shaBroken)
        if ($r.Code -eq 0) { Fail "$shell takeover (c): a build that does not start was reported as installed" }
        if ((Events-Count "rollback failed") -ne 1) { Fail "$shell takeover (c): the failing rollback was not called once" }
        if ($r.Output -notmatch "rollback is incomplete") { Fail "$shell takeover (c): the failure does not report the incomplete rollback" }
        Assert-Running $shaA $text1 "$shell takeover (c) after the failure"

        #    (d) The same on a fresh install: nothing to put back, but the
        #    program stays, since the operator needs it to finish the rollback.
        Clean-Slate
        [IO.File]::WriteAllText((Join-Path $StandInDir "rollback-fails"), "")
        $r = Invoke-InstallerIn $shell $installer (Profile-Args "broken.exe" $shaBroken)
        if ($r.Code -eq 0) { Fail "$shell takeover (d): a build that does not start was reported as installed" }
        if ($r.Output -notmatch "rollback is incomplete") { Fail "$shell takeover (d): the failure does not report the incomplete rollback" }
        if ((Service-Status) -ne "absent") { Fail "$shell takeover (d): the service was left" }
        if (-not (Test-Path -LiteralPath $bin)) { Fail "$shell takeover (d): the program needed to finish the rollback was removed" }
        Remove-Item -Force (Join-Path $StandInDir "rollback-fails")

        #    (e) `takeover` exits 7 over a running node: the old files and the
        #    service definition are back, but the service is stopped and its
        #    autostart is off, so a reboot does not start it.
        Clean-Slate
        $r = Invoke-InstallerIn $shell $installer (Install-Args "a.exe" $shaA $config1)
        if ($r.Code -ne 0) { Fail "$shell takeover (e): the first install failed" }
        [IO.File]::WriteAllText((Join-Path $StandInDir "takeover-fails"), "")
        $r = Invoke-InstallerIn $shell $installer (Profile-Args "b.exe" $shaB)
        Remove-Item -Force (Join-Path $StandInDir "takeover-fails")
        if ($r.Code -eq 0) { Fail "$shell takeover (e): a takeover that could not be undone was reported as installed" }
        if ($r.Output -notmatch "autostart is off") { Fail "$shell takeover (e): the failure does not say that autostart is off" }
        if ((Service-Status) -ne "Stopped") { Fail "$shell takeover (e): the service is not registered and stopped" }
        $startType = (Get-Service -Name $serviceName).StartType.ToString()
        if ($startType -ne "Manual" -and $startType -ne "Disabled") { Fail "$shell takeover (e): the start type is $startType" }
        if ((Get-Sha256 $bin) -ne $shaA) { Fail "$shell takeover (e): the old program was not restored" }
        if ((Config-Text) -ne $text1) { Fail "$shell takeover (e): the old configuration was not restored" }
        Clean-Slate

        # 9. A fresh install, then -Purge.
        Clean-Slate
        $r = Invoke-InstallerIn $shell $installer (Install-Args "a.exe" $shaA $config1)
        if ($r.Code -ne 0) { Fail "$shell fresh install after the failure failed" }
        Assert-Running $shaA $text1 "$shell fresh install after a failure"
        $r = Invoke-InstallerIn $shell $installer @("-Uninstall", "-Purge")
        if ($r.Code -ne 0) { Fail "$shell uninstall -Purge failed" }
        Assert-Clean
        if (Test-Path -LiteralPath $configInstalled) { Fail "$shell -Purge kept the configuration" }
        if (Test-Path -LiteralPath $programDir) {
            if (@(Get-ChildItem -LiteralPath $programDir -Force | Where-Object { $_.Name -ne "device" }).Count -gt 0) { Fail "$shell the program folder was not cleaned" }
        }
        Write-Host "::endgroup::"
    }
    Write-Host "Windows node installer test passed"
}
finally {
    Stop-Process -Id $script:origin.Process.Id -Force -ErrorAction SilentlyContinue
    Remove-TestCa
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $StandInDir "rollback-fails")
    & pwsh -NoProfile -File $installer -Uninstall -Purge *> $null
}
