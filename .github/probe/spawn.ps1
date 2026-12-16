param([int]$Count = 100, [int]$Parallel = 1, [int]$Load = 0)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "third_party/mitm_anixops/mitm_anixops").Path
$runner = Join-Path $root "e2e/script_runtime/anixops_runner.js"
$script = Join-Path $root "tests/fixtures/runner_replay_script.js"
$node = (Get-Command node).Source
$burners = @()
for ($i = 0; $i -lt $Load; $i++) {
  $burners += Start-Job { $x = 0; while ($true) { $x = ($x + 1) % 1000003 } }
}
$worker = {
  param($id, $count, $node, $runner, $script)
  $dir = Join-Path $env:RUNNER_TEMP "probe-$id"
  New-Item -ItemType Directory -Force $dir | Out-Null
  $body = Join-Path $dir "body.txt"; [System.IO.File]::WriteAllText($body, '{"a":1}')
  $store = Join-Path $dir "store.json"
  $times = New-Object System.Collections.Generic.List[double]
  $slow = @()
  for ($i = 0; $i -lt $count; $i++) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $node
    $psi.Arguments = "`"$runner`" --script `"$script`" --url https://example.com/resource --argument x --body `"$body`" --phase request --method GET --timeoutMs 20000 --requestHeaders {} --store `"$store`""
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardInput = $true
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit(5000)) {
      $cpu5 = $p.TotalProcessorTime.TotalMilliseconds
      $threads = $p.Threads.Count
      $ws = [math]::Round($p.WorkingSet64 / 1MB, 1)
      $exited = $p.WaitForExit(90000)
      $slow += "run $i stuck: cpu_ms@5s=$cpu5 threads=$threads ws_mb=$ws exited_within_95s=$exited total_s=$([math]::Round($sw.Elapsed.TotalSeconds,1)) cpu_ms_end=$($p.TotalProcessorTime.TotalMilliseconds)"
      if (-not $exited) { $p.Kill() }
    }
    $p.WaitForExit()
    $sw.Stop()
    $times.Add($sw.Elapsed.TotalMilliseconds)
    $text = $out.Result
    if ($p.ExitCode -ne 0 -or $text -notmatch "requestRuntime") { $slow += "run $i exit=$($p.ExitCode) out=$($text.Trim())" }
    $p.Dispose()
  }
  [pscustomobject]@{ id = $id; times = $times.ToArray(); slow = $slow }
}
$jobs = @()
for ($j = 0; $j -lt $Parallel; $j++) {
  $jobs += Start-ThreadJob -ScriptBlock $worker -ArgumentList $j, $Count, $node, $runner, $script
}
$results = $jobs | Wait-Job | Receive-Job
$burners | Stop-Job -PassThru | Remove-Job
$all = $results | ForEach-Object { $_.times } | Sort-Object
$n = $all.Count
"runs=$n parallel=$Parallel load=$Load"
"p50_ms=$([math]::Round($all[[int]($n*0.5)],1)) p90_ms=$([math]::Round($all[[int]($n*0.9)],1)) p99_ms=$([math]::Round($all[[int]($n*0.99)],1)) max_ms=$([math]::Round($all[$n-1],1))"
"over_1s=$(($all | Where-Object { $_ -gt 1000 }).Count) over_3s=$(($all | Where-Object { $_ -gt 3000 }).Count) over_5s=$(($all | Where-Object { $_ -gt 5000 }).Count)"
$results | ForEach-Object { $_.slow } | ForEach-Object { "SLOW $_" }
