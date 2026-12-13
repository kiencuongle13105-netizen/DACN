$ErrorActionPreference = "Stop"

$DacnProjectRoot = "$env:USERPROFILE\Downloads\DACN-GGUF-Q4"
Set-Location $DacnProjectRoot

$runId = Get-Date -Format "yyyyMMdd_HHmmss"
$out = Join-Path $DacnProjectRoot "evaluation\v4_atomic_discovery_$runId"

New-Item -ItemType Directory -Path $out -Force | Out-Null

Import-Module Invoke-AtomicRedTeam -ErrorAction Stop

$PSDefaultParameterValues = @{
    "Invoke-AtomicTest:PathToAtomicsFolder" = "C:\AtomicRedTeam\atomics"
}

function Save-Json {
    param($Data, $Path)

    ConvertTo-Json -InputObject $Data -Depth 30 |
        Set-Content -Path $Path -Encoding UTF8
}

function Read-Audit {
    Get-Content "$DacnProjectRoot\data\decision_audit.jsonl" |
        ForEach-Object {
            try {
                $_ | ConvertFrom-Json -ErrorAction Stop
            }
            catch {}
        }
}

function Read-DefenderEvents {
    param($Start, $End)

    try {
        $events = @(
            Get-WinEvent -FilterHashtable @{
                LogName = "Microsoft-Windows-Windows Defender/Operational"
                Id = 1116,1117,1118,1119,1121,1122
                StartTime = $Start
                EndTime = $End
            } -ErrorAction Stop |
                ForEach-Object {
                    [PSCustomObject]@{
                        EventId = $_.Id
                        RecordId = $_.RecordId
                        TimeCreated = $_.TimeCreated.ToString("o")
                        Message = $_.Message
                        Xml = $_.ToXml()
                    }
                }
        )

        return @{
            Status = "OK"
            Events = $events
            Error = $null
        }
    }
    catch {
        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
            return @{
                Status = "NO_MATCHING_EVENTS"
                Events = @()
                Error = $null
            }
        }

        return @{
            Status = "QUERY_ERROR"
            Events = @()
            Error = $_.Exception.Message
        }
    }
}

$cases = @(
    @{
        Id = "AT01"
        Technique = "T1057"
        Guid = "3b3809b6-a54b-4f5b-8aff-cb51f2e97b34"
        Name = "Get-Process"
    },
    @{
        Id = "AT02"
        Technique = "T1124"
        Guid = "1d5711d6-655c-4a47-ae9c-6503c74fa877"
        Name = "Get-Date"
    },
    @{
        Id = "AT03"
        Technique = "T1082"
        Guid = "c187c9bc-4511-40b3-aa10-487b2c70b6a5"
        Name = "Get-PSDrive"
    },
    @{
        Id = "AT04"
        Technique = "T1057"
        Number = 2
        Name = "tasklist"
    }
)

Start-Transcript -Path "$out\console.txt"

try {

    Write-Host "`n=====================================" -ForegroundColor Cyan
    Write-Host " DACN EDR VS WINDOWS DEFENDER"
    Write-Host " OFFICIAL ATOMIC RED TEAM BENCHMARK"
    Write-Host "=====================================" -ForegroundColor Cyan

    $task = Get-ScheduledTask -TaskName "DACN-EDR-V32"

    if ($task.State -ne "Running") {
        throw "EDR is not running"
    }

    $heartbeat = Get-Content "$DacnProjectRoot\data\heartbeat.json" -Raw |
        ConvertFrom-Json

    $heartbeatAge = (
        [datetimeoffset]::UtcNow -
        [datetimeoffset]::Parse($heartbeat.updated_utc)
    ).TotalSeconds

    if ($heartbeatAge -gt 120) {
        throw "EDR heartbeat is stale"
    }

    if ($heartbeat.response_mode -ne "SIMULATION_ONLY") {
        throw "Unexpected response mode"
    }

    $defenderBefore = Get-MpComputerStatus

    if (-not $defenderBefore.AntivirusEnabled -or
        -not $defenderBefore.RealTimeProtectionEnabled) {
        throw "Windows Defender protection is not active"
    }

    Save-Json $heartbeat "$out\heartbeat_before.json"
    Save-Json $defenderBefore "$out\defender_before.json"

    Write-Host "[PASS] EDR running" -ForegroundColor Green
    Write-Host "[PASS] Defender protection enabled" -ForegroundColor Green

    $results = @()

    foreach ($case in $cases) {

        Write-Host "`n=====================================" -ForegroundColor Yellow
        Write-Host "TEST $($case.Id): $($case.Technique)"
        Write-Host "$($case.Name)"
        Write-Host "=====================================" -ForegroundColor Yellow

        $caseDir = Join-Path $out $case.Id

        New-Item -ItemType Directory `
            -Path $caseDir -Force | Out-Null

        $log = Join-Path $caseDir "atomic_execution.csv"

        $params = @{
            AtomicTechnique = $case.Technique
        }

        if ($case.Guid) {
            $params.TestGuids = $case.Guid
        }
        else {
            $params.TestNumbers = $case.Number
        }

        $beforeIds = @(
            Read-Audit |
                ForEach-Object { "$($_.record_id)" }
        )

        $start = Get-Date

        $row = [ordered]@{
            CaseId = $case.Id
            Technique = $case.Technique
            TestName = $case.Name
            GroundTruth = "BENIGN_CONTROLLED_DISCOVERY"
            ExecutionStatus = "NOT_CONFIRMED"
            AtomicPid = $null
            AtomicExitCode = $null
            EDRStatus = "NOT_MATCHED"
            RecordId = $null
            InitialClassification = $null
            FinalClassification = $null
            EDRReviewRequired = $null
            EDRLatencyMs = $null
            EDRAction = $null
            DefenderLogStatus = $null
            Defender1116Count = $null
            Defender1117Count = $null
            DefenderAttribution = "NOT_ESTABLISHED"
            Error = $null
        }

        try {

            Invoke-AtomicTest @params -ShowDetails

            Invoke-AtomicTest @params `
                -ExecutionLogPath $log

            if (Test-Path $log) {

                $atomic = Import-Csv $log |
                    Select-Object -Last 1

                if ($null -ne $atomic) {

                    $row.AtomicPid = $atomic.ProcessId
                    $row.AtomicExitCode = $atomic.ExitCode

                    if ("$($atomic.ExitCode)" -eq "0") {
                        $row.ExecutionStatus = "SUCCESS"
                    }
                    else {
                        $row.ExecutionStatus = "NONZERO_OR_UNKNOWN_EXIT"
                    }

                    Save-Json $atomic "$caseDir\atomic_record.json"

                    Write-Host "[ATOMIC] PID: $($atomic.ProcessId)"

                    if ($atomic.ProcessId) {

                        $deadline = (Get-Date).AddSeconds(150)

                        do {
                            $match = Read-Audit |
                                Where-Object {

                                    $validTime = $false

                                    try {
                                        $stamp = [datetimeoffset]::Parse(
                                            $_.event_time_utc
                                        )

                                        $validTime = (
                                            $stamp -ge $start.ToUniversalTime()
                                        )
                                    }
                                    catch {}

                                    "$($_.pid)" -eq "$($atomic.ProcessId)" -and
                                    "$($_.record_id)" -notin $beforeIds -and
                                    $_.model_version -eq "V42_BOUNDED_REACT_V3_SCALE_100" -and
                                    $validTime

                                } |
                                Select-Object -Last 1

                            if ($match) {
                                break
                            }

                            Start-Sleep -Seconds 2

                        } while ((Get-Date) -lt $deadline)

                        if ($match) {

                            $row.EDRStatus = "MATCHED"
                            $row.RecordId = $match.record_id

                            $row.InitialClassification =
                                $match.initial_classification

                            $row.FinalClassification =
                                $match.classification

                            $row.EDRReviewRequired = (
                                $match.policy_status -eq "REVIEW_REQUIRED"
                            )

                            $row.EDRLatencyMs =
                                $match.slm_latency_ms

                            $row.EDRAction =
                                $match.executed_action

                            Save-Json $match "$caseDir\edr_audit.json"

                            Write-Host "[EDR] Classification: $($match.classification)" -ForegroundColor Cyan
                            Write-Host "[EDR] Policy: $($match.policy_status)"
                            Write-Host "[EDR] Latency: $($match.slm_latency_ms) ms"
                            Write-Host "[EDR] Action: $($match.executed_action)"
                        }
                        else {
                            $row.EDRStatus = "AUDIT_TIMEOUT"

                            Write-Host "[EDR] No matching audit" -ForegroundColor Yellow
                        }
                    }
                }
            }

        }
        catch {
            $row.Error = $_.Exception.Message
            Write-Warning $row.Error
        }

        Start-Sleep -Seconds 10

        $end = Get-Date

        $def = Read-DefenderEvents -Start $start -End $end

        Save-Json $def "$caseDir\defender_events.json"

        $row.DefenderLogStatus = $def.Status

        if ($def.Status -ne "QUERY_ERROR") {

            $row.Defender1116Count = @(
                $def.Events |
                    Where-Object { $_.EventId -eq 1116 }
            ).Count

            $row.Defender1117Count = @(
                $def.Events |
                    Where-Object { $_.EventId -eq 1117 }
            ).Count
        }

        $results += [PSCustomObject]$row

        Save-Json $row "$caseDir\comparison.json"
        Save-Json $results "$out\comparison.json"

        $results | Export-Csv "$out\comparison.csv" `
            -NoTypeInformation -Encoding UTF8

        Write-Host "`n[RESULT]" -ForegroundColor Green
        [PSCustomObject]$row | Format-List

        Start-Sleep -Seconds 3
    }

    Write-Host "`n=====================================" -ForegroundColor Magenta
    Write-Host "RT01: MANAGED CHILD REAL TERMINATION"
    Write-Host "=====================================" -ForegroundColor Magenta

    $killDir = Join-Path $out "RT01"

    New-Item -ItemType Directory `
        -Path $killDir -Force | Out-Null

    $killStart = Get-Date

    & "$DacnProjectRoot\.venv-gguf\Scripts\python.exe" `
        "$DacnProjectRoot\demo_real_response.py" |
        Tee-Object -FilePath "$killDir\console.txt"

    $killExit = $LASTEXITCODE

    $killFiles = @(
        Get-ChildItem "$DacnProjectRoot\evaluation\real_response_demo" `
            -Filter "demo_*.json" |
            Where-Object {
                $_.LastWriteTime -ge $killStart
            } |
            Sort-Object LastWriteTime -Descending
    )

    if ($killFiles.Count -gt 0) {
        Copy-Item $killFiles[0].FullName `
            "$killDir\real_response.json"
    }

    Start-Sleep -Seconds 10

    $killDef = Read-DefenderEvents `
        -Start $killStart -End (Get-Date)

    Save-Json $killDef "$killDir\defender_events.json"

    $defenderAfter = Get-MpComputerStatus

    Save-Json $defenderAfter "$out\defender_after.json"

    $valid = @(
        $results | Where-Object {
            $_.ExecutionStatus -eq "SUCCESS" -and
            $_.EDRStatus -eq "MATCHED"
        }
    )

    $fp = @(
        $valid | Where-Object {
            $_.FinalClassification -eq "MALICIOUS"
        }
    ).Count

    $summary = [ordered]@{
        RunId = $runId
        AtomicMethod = "OFFICIAL_INVOKE_ATOMIC_TEST"
        PlannedAtomicCases = $cases.Count
        SuccessfulAtomicCases = @(
            $results |
                Where-Object {
                    $_.ExecutionStatus -eq "SUCCESS"
                }
        ).Count
        EDRMatchedCases = $valid.Count
        EDRRawFalsePositives = $fp
        EDRRawFPRPercent = $null
        EDRMeanLatencyMs = $null
        DefenderRealtimeBefore =
            $defenderBefore.RealTimeProtectionEnabled
        DefenderRealtimeAfter =
            $defenderAfter.RealTimeProtectionEnabled
        DefenderAttribution =
            "TIME_WINDOW_ONLY_REQUIRES_REVIEW"
        DetectionRate = $null
        RealContainmentRate = $null
        RealResponseDemoExitCode = $killExit
        ResponseMode = "SIMULATION_ONLY"
    }

    if ($valid.Count -gt 0) {

        $summary.EDRRawFPRPercent = [math]::Round(
            100 * $fp / $valid.Count, 2
        )

        $summary.EDRMeanLatencyMs = (
            $valid |
                Measure-Object EDRLatencyMs -Average
        ).Average
    }

    Save-Json $summary "$out\summary.json"

    Write-Host "`n=====================================" -ForegroundColor Cyan
    Write-Host " FINAL COMPARISON"
    Write-Host "=====================================" -ForegroundColor Cyan

    $results |
        Format-Table CaseId,Technique,
            ExecutionStatus,EDRStatus,
            FinalClassification,EDRLatencyMs,
            Defender1116Count,Defender1117Count `
            -AutoSize

    $summary | ConvertTo-Json -Depth 10

    Write-Host "`nBENCHMARK FINISHED" -ForegroundColor Green
    Write-Host "RESULT DIRECTORY: $out" -ForegroundColor Green
}
finally {
    Stop-Transcript
}


