#requires -Version 5.1
<#
.SYNOPSIS
Offline heuristic PAN-OS CLI set-format security assessment (v1.0.1).
.EXAMPLE
.\Invoke-PaloAltoSecurityAssessment.ps1 -ConfigPath .\firewall.txt -OutputPath .\SecurityAssessment -ExternalZone untrust
.NOTES
Only standalone firewall 'set' snapshots, not Panorama templates, command histories or XML.
No device connections, no configuration changes. Unspecified settings are not assumed insecure.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConfigPath,
    [string]$OutputPath = (Join-Path (Get-Location) 'PaloAlto-SecurityAssessment'),
    [string[]]$ExternalZone = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$inputFile = Get-Item -LiteralPath $ConfigPath
if ($inputFile.PSIsContainer) { throw 'ConfigPath must be a file.' }
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if (Test-Path -LiteralPath $root) {
    if (!(Test-Path -LiteralPath $root -PathType Container) -or @(Get-ChildItem -LiteralPath $root -Force).Count) { throw 'OutputPath must be new or empty.' }
}
# A tokeniser, not a shell interpreter. Quotes and bracketed lists are supported.
function Get-Tokens([string]$Line) {
    $pattern = '"(?:\\.|[^"\\])*"|\[|\]|[^\s\[\]"]+'
    $matches = [regex]::Matches($Line,$pattern)
    $pos = 0
    foreach ($m in $matches) {
        if ($Line.Substring($pos,$m.Index-$pos).Trim()) { throw 'Unrecognised token' }
        $pos = $m.Index+$m.Length
        $s = $m.Value
        if ($s.StartsWith('"')) { $s = $s.Substring(1,$s.Length-2) -replace '\\(["\\])','$1' }
        elseif ($s -in @('[',']')) { continue }
        $s
    }
    if ($Line.Substring($pos).Trim()) { throw 'Unrecognised trailing text' }
}
$entities = [ordered]@{}
$coverage = New-Object 'System.Collections.Generic.List[object]'
$results = New-Object 'System.Collections.Generic.List[object]'
$stats = @{Set=0;Mapped=0;Other=0;Malformed=0;NonSet=0}
function New-Entity($Scope,$Kind,$Name) {
    $key = [string]::Join([string][char]31,@($Scope,$Kind,$Name))
    if (!$entities.Contains($key)) { $entities[$key] = [pscustomobject]@{Scope=$Scope;Kind=$Kind;Name=$Name;Fields=@{};Lines=@{}} }
    $entities[$key]
}
function Store($Entity,[string]$Field,[string[]]$Value,[int]$Line) {
    if (!$Entity.Fields.ContainsKey($Field)) { $Entity.Fields[$Field] = @(); $Entity.Lines[$Field] = @() }
    $Entity.Fields[$Field] = @($Entity.Fields[$Field] + $Value | Select-Object -Unique)
    $Entity.Lines[$Field] = @($Entity.Lines[$Field] + $Line | Select-Object -Unique)
}
function Field($Entity,[string]$Key) { if ($Entity.Fields.ContainsKey($Key)) { $Entity.Fields[$Key] } }
function Has($Entity,[string]$Key,[string]$Value) { return (@(Field $Entity $Key) -contains $Value) }
function One($Entity,[string]$Key,[string]$Value) { $v = @(Field $Entity $Key); return ($v.Count -eq 1 -and $v[0] -eq $Value) }
function EvidenceLines($Entity,[string[]]$Keys) {
    $nums = @(foreach ($k in $Keys) { if ($Entity.Lines.ContainsKey($k)) { $Entity.Lines[$k] } })
    return (($nums | Sort-Object -Unique) -join ', ')
}
$device = New-Entity '(device)' 'Device' 'Management and system'
$lineNo = 0
foreach ($line in Get-Content -LiteralPath $inputFile.FullName -Encoding UTF8) {
    $lineNo++
    if ($line -match '^\s*(#.*)?$') { continue }
    if ($line -notmatch '^\s*set\s+') { $stats.NonSet++; $coverage.Add([pscustomobject]@{Line=$lineNo;Reason='Non-set line ignored; snapshot format required'}); continue }
    $stats.Set++
    try { $t = @(Get-Tokens $line.Trim()) } catch { $stats.Malformed++; $coverage.Add([pscustomobject]@{Line=$lineNo;Reason='Tokenisation failed'}); continue }
    if ($t.Count -lt 3) { $stats.Malformed++; $coverage.Add([pscustomobject]@{Line=$lineNo;Reason='Incomplete set command'}); continue }
    $p = @($t | Select-Object -Skip 1); $scope = '(unscoped)'
    if ($p[0] -eq 'vsys' -and $p.Count -ge 3) { $scope = $p[1]; $p = @($p | Select-Object -Skip 2) }
    elseif ($p[0] -eq 'shared' -and $p.Count -ge 2) { $scope = '(shared)'; $p = @($p | Select-Object -Skip 1) }
    $mapped = $false
    # Only store fields needed for checks; never store raw commands, credentials or key material.
    if ($p.Count -ge 3 -and $p[0] -eq 'deviceconfig' -and $scope -eq '(unscoped)') {
        if ($p[1] -eq 'system' -and $p.Count -ge 4) {
            if ($p[2] -eq 'service' -and $p.Count -eq 5 -and $p[3] -in @('disable-http','disable-telnet','disable-ssh','disable-https','disable-snmp','disable-userid-service')) { Store $device $p[3] @($p[4]) $lineNo; $mapped=$true }
            elseif ($p[2] -eq 'permitted-ip' -and $p[3] -match '^[0-9a-fA-F:.]+(?:/\d+)?$') { Store $device 'permitted-ip' @($p[3]) $lineNo; $mapped=$true }
            elseif ($p[2] -eq 'update-schedule' -and $p.Count -ge 5 -and $p[3] -in @('anti-virus','threats','wildfire')) {
                $feature=$p[3]; $rest=@($p | Select-Object -Skip 4)
                $idx=[array]::IndexOf($rest,'action'); if ($idx -ge 0 -and ($idx+1) -lt $rest.Count) { Store $device "update-$feature-action" @($rest[$idx+1]) $lineNo }
                $idx=[array]::IndexOf($rest,'recurring'); if ($idx -ge 0 -and ($idx+1) -lt $rest.Count) { Store $device "update-$feature-frequency" @($rest[$idx+1]) $lineNo }
                $mapped=$true
            }
            elseif ($p[2] -in @('panorama-server','panorama-server-2','panorama')) { Store $device 'panorama-reference' @('present') $lineNo; $mapped=$true }
        }
        elseif ($p[1] -eq 'high-availability' -and $p.Count -eq 4 -and $p[2] -eq 'enabled') { Store $device 'ha-enabled' @($p[3]) $lineNo; $mapped=$true }
    }
    elseif ($p.Count -ge 5 -and $p[0] -in @('rulebase','pre-rulebase','post-rulebase') -and $p[1] -in @('security','nat','default-security-rules','decryption','application-override') -and $p[2] -eq 'rules') {
        $e=New-Entity $scope "$($p[0])/$($p[1])" $p[3]; $f=$p[4]; $rest=@($p | Select-Object -Skip 5)
        if ($f -in @('from','to','source','destination','source-user','application','service','category','action','disabled','log-start','log-end','log-setting','negate-source','negate-destination','rule-type','schedule')) { if ($rest.Count) { Store $e $f $rest $lineNo; $mapped=$true } }
        elseif ($f -eq 'description' -and $rest.Count) { Store $e 'description' @('present') $lineNo; $mapped=$true }
        elseif ($f -eq 'profile-setting' -and $rest.Count -ge 2) {
            if ($rest[0] -eq 'group') { Store $e 'profile-group' @($rest | Select-Object -Skip 1) $lineNo; $mapped=$true }
            elseif ($rest[0] -eq 'profiles' -and $rest.Count -ge 3 -and $rest[1] -in @('virus','spyware','vulnerability','url-filtering','wildfire-analysis','file-blocking','data-filtering')) { Store $e "profile-$($rest[1])" @($rest | Select-Object -Skip 2) $lineNo; $mapped=$true }
        }
        elseif ($p[1] -eq 'nat' -and $f -in @('destination-translation','dynamic-destination-translation','source-translation')) { Store $e $f @('present') $lineNo; $mapped=$true }
    }
    elseif ($p.Count -ge 4 -and $p[0] -eq 'zone') {
        $e=New-Entity $scope 'Zone' $p[1]
        if ($p[2] -eq 'network' -and $p[3] -in @('layer3','layer2','virtual-wire','tap','tunnel','zone-protection-profile') -and $p.Count -ge 5) { Store $e $p[3] @($p | Select-Object -Skip 4) $lineNo; $mapped=$true }
    }
    elseif ($p.Count -ge 5 -and $p[0] -eq 'network' -and $p[1] -eq 'profiles' -and $p[2] -eq 'interface-management-profile') {
        $e=New-Entity '(device)' 'ManagementProfile' $p[3]; $f=$p[4]
        if ($p.Count -ge 6 -and $f -in @('http','https','telnet','ssh','snmp','ping','response-pages','userid-service','userid-syslog-listener-ssl','userid-syslog-listener-udp')) { Store $e $f @($p[5]) $lineNo; $mapped=$true }
        elseif ($p.Count -ge 6 -and $f -eq 'permitted-ip') { Store $e $f @($p[5]) $lineNo; $mapped=$true }
    }
    elseif ($p.Count -ge 7 -and $p[0] -eq 'network' -and $p[1] -eq 'ike' -and $p[2] -eq 'crypto-profiles' -and $p[3] -in @('ike-crypto-profiles','ipsec-crypto-profiles')) {
        $e=New-Entity '(device)' $p[3] $p[4]; $f=$p[5]; $rest=@($p | Select-Object -Skip 6)
        if ($f -in @('encryption','hash','dh-group')) { Store $e $f $rest $lineNo; $mapped=$true }
        elseif ($f -in @('esp','ah') -and $rest.Count -ge 2 -and $rest[0] -in @('encryption','authentication')) { Store $e "$f-$($rest[0])" @($rest | Select-Object -Skip 1) $lineNo; $mapped=$true }
    }
    elseif ($p.Count -ge 6 -and $p[0] -eq 'network' -and $p[1] -eq 'ike' -and $p[2] -eq 'gateway') {
        $e=New-Entity '(device)' 'IKEGateway' $p[3]
        if ($p[4] -eq 'protocol' -and $p[5] -eq 'version' -and $p.Count -eq 7) { Store $e 'version' @($p[6]) $lineNo; $mapped=$true }
    }
    if ($mapped) { $stats.Mapped++ } else { $stats.Other++; $coverage.Add([pscustomobject]@{Line=$lineNo;Reason='Outside supported assessment fields (may be valid PAN-OS)'}) }
}
if (!$stats.Set) { throw 'No CLI set commands detected. Supply a standalone firewall set-format snapshot, not XML.' }
# Reject mutation histories rather than assessing an incorrect reconstructed state.
if (Select-String -LiteralPath $inputFile.FullName -Pattern '^\s*(delete|move|rename|clone|override|revert|edit|commit|load|set\s+system\s+setting\s+target-vsys)\b' -Quiet) { throw 'Command history or target-vsys changes detected. Supply a single full set-format snapshot.' }
# Rule catalogue. Risk is a proposed review priority, not a CVSS score.
$catalog = [ordered]@{}
function Register-AssessmentCheck($Id,$Domain,$Title,$Risk,$Fix) { $catalog[$Id]=[pscustomobject]@{Id=$Id;Domain=$Domain;Title=$Title;Risk=$Risk;Recommendation=$Fix} }
Register-AssessmentCheck 'PA-MGT-001' 'Management' 'Disable HTTP management' 'High' 'Use HTTPS and restricted management access.'
Register-AssessmentCheck 'PA-MGT-002' 'Management' 'Disable Telnet management' 'High' 'Use SSH and restricted management access.'
Register-AssessmentCheck 'PA-MGT-003' 'Management' 'Management source restrictions' 'High' 'Restrict permitted source addresses and verify upstream ACLs.'
Register-AssessmentCheck 'PA-MGT-004' 'Management' 'SNMP configuration review' 'Medium' 'Confirm SNMPv3 authPriv, source restrictions and monitoring need.'
Register-AssessmentCheck 'PA-MGT-005' 'Management' 'Interface management HTTP and Telnet' 'High' 'Disable insecure services on management profiles; verify attachment and exposure.'
Register-AssessmentCheck 'PA-MGT-006' 'Management' 'Interface management permitted IPs' 'High' 'Restrict source addresses on profiles providing administrative access.'
Register-AssessmentCheck 'PA-POL-001' 'Policy' 'Broad allow rule' 'High' 'Restrict source, destination, applications and services to business requirements.'
Register-AssessmentCheck 'PA-POL-002' 'Policy' 'Application any' 'Medium' 'Use application-specific rules; validate dependencies.'
Register-AssessmentCheck 'PA-POL-003' 'Policy' 'Service any' 'Medium' 'Use application-default or justified restricted services.'
Register-AssessmentCheck 'PA-POL-004' 'Policy' 'Wildcard security zone' 'Medium' 'Use explicit zones where possible; review rule purpose.'
Register-AssessmentCheck 'PA-POL-005' 'Policy' 'Rule description' 'Low' 'Record business purpose, owner and change reference.'
Register-AssessmentCheck 'PA-POL-006' 'Policy' 'Disabled rule hygiene' 'Low' 'Review disabled rules with their owners before removal.'
Register-AssessmentCheck 'PA-POL-007' 'Policy' 'External zone broad source' 'High' 'Validate exposure, source restrictions and approved exceptions.'
Register-AssessmentCheck 'PA-THR-001' 'Threat prevention' 'Security profile attachment' 'High' 'Verify appropriate security profiles or a profile group on allow rules.'
Register-AssessmentCheck 'PA-THR-002' 'Threat prevention' 'Core threat profile coverage' 'High' 'Validate antivirus, anti-spyware and vulnerability protection, including group definitions and licensing.'
Register-AssessmentCheck 'PA-LOG-001' 'Logging' 'Session end logging' 'Medium' 'Enable session-end logging unless an approved exception exists.'
Register-AssessmentCheck 'PA-LOG-002' 'Logging' 'Log forwarding profile' 'Medium' 'Verify forwarding to central logging and retention.'
Register-AssessmentCheck 'PA-LOG-003' 'Logging' 'Default rule logging' 'Medium' 'Review intrazone-default and interzone-default logging and central forwarding.'
Register-AssessmentCheck 'PA-ZON-001' 'Segmentation' 'Zone protection profile' 'Medium' 'Assess zone protection and tune protections for the zone.'
Register-AssessmentCheck 'PA-NAT-001' 'NAT' 'Broad destination NAT source' 'High' 'Validate published services, source restrictions, security policy and actual exposure.'
Register-AssessmentCheck 'PA-VPN-001' 'VPN' 'IKEv1 permitted' 'Medium' 'Prefer IKEv2 where peer compatibility and policy permit.'
Register-AssessmentCheck 'PA-VPN-002' 'VPN' 'Legacy encryption algorithms' 'High' 'Review crypto profiles for DES, 3DES or null encryption; migrate safely.'
Register-AssessmentCheck 'PA-VPN-003' 'VPN' 'Legacy hash algorithms' 'Medium' 'Review MD5 and SHA-1 in accordance with cryptographic policy.'
Register-AssessmentCheck 'PA-VPN-004' 'VPN' 'Weak DH groups' 'High' 'Review DH groups 1, 2 and 5; agree stronger groups with peers.'
Register-AssessmentCheck 'PA-UPD-001' 'Updates' 'Content update action' 'High' 'Confirm approved automatic download-and-install schedule and successful update history.'
Register-AssessmentCheck 'PA-UPD-002' 'Updates' 'Content update recurrence' 'Medium' 'Review update frequency, licensing and successful installation history.'
Register-AssessmentCheck 'PA-HA-001' 'Resilience' 'High availability' 'Medium' 'Confirm availability requirements and operational failover testing.'
Register-AssessmentCheck 'PA-OPS-001' 'Operational evidence' 'Panorama policy inheritance' 'High' 'Obtain effective pushed policy and template configuration.'
Register-AssessmentCheck 'PA-OPS-002' 'Operational evidence' 'Administrator MFA and RBAC' 'High' 'Review administrator roles, authentication and MFA evidence.'
Register-AssessmentCheck 'PA-OPS-003' 'Operational evidence' 'Software lifecycle and vulnerabilities' 'High' 'Obtain exact running version and compare with vendor advisories and support lifecycle.'
Register-AssessmentCheck 'PA-OPS-004' 'Operational evidence' 'Rule hit counts and shadowing' 'Medium' 'Collect rule usage, effective ordered policies and object resolution.'
Register-AssessmentCheck 'PA-OPS-005' 'Operational evidence' 'Backup and restore' 'Medium' 'Verify encrypted backups and restore tests.'
Register-AssessmentCheck 'PA-OPS-006' 'Operational evidence' 'Decryption coverage' 'Medium' 'Review effective SSL decryption, exclusions, certificates and legal requirements.'
Register-AssessmentCheck 'PA-OPS-007' 'Operational evidence' 'GlobalProtect and remote access' 'High' 'Review portals, gateways, authentication, MFA, HIP and exposure.'
function Emit($Id,$Entity,$Outcome,$Evidence,[string[]]$Keys) {
    $c=$catalog[$Id]
    $results.Add([pscustomobject][ordered]@{CheckId=$Id;Domain=$c.Domain;Check=$c.Title;Scope=$Entity.Scope;Type=$Entity.Kind;Target=$Entity.Name;Outcome=$Outcome;Priority=$c.Risk;Evidence=$Evidence;SourceLines=(EvidenceLines $Entity $Keys);Recommendation=$c.Recommendation})
}
function Check-YesNo($Id,$Entity,$Key,$Desired,$BadOutcome='FAIL') {
    $v=@(Field $Entity $Key)
    if ($v.Count -ne 1 -or $v[0] -notin @('yes','no')) { Emit $Id $Entity 'REVIEW' "$Key missing or ambiguous; effective value not established" @($Key) }
    elseif ($v[0] -eq $Desired) { Emit $Id $Entity 'PASS' "$Key=$Desired" @($Key) }
    else { Emit $Id $Entity $BadOutcome "$Key=$($v[0])" @($Key) }
}
function Check-Wildcard($Id,$Entity,$Key,$BadOutcome='REVIEW') {
    $v=@(Field $Entity $Key)
    if (!$v.Count) { Emit $Id $Entity 'REVIEW' "$Key not observed" @($Key) }
    elseif ($v -contains 'any') { Emit $Id $Entity $BadOutcome "$Key includes any" @($Key) }
    else { Emit $Id $Entity 'PASS' "$Key has no literal any; objects not expanded" @($Key) }
}
function Check-Restriction($Id,$Entity) {
    $v=@(Field $Entity 'permitted-ip')
    if (!$v.Count) { Emit $Id $Entity 'REVIEW' 'No explicit permitted IPs observed; verify effective restrictions' @('permitted-ip') }
    elseif ($v | Where-Object { $_ -in @('0.0.0.0/0','::/0','any') }) { Emit $Id $Entity 'FAIL' 'Explicit unrestricted permitted IP range' @('permitted-ip') }
    else { Emit $Id $Entity 'REVIEW' 'Permitted IP entries exist; confirm scope, address validity and upstream controls' @('permitted-ip') }
}
Check-YesNo 'PA-MGT-001' $device 'disable-http' 'yes'
Check-YesNo 'PA-MGT-002' $device 'disable-telnet' 'yes'
Check-Restriction 'PA-MGT-003' $device
Check-YesNo 'PA-MGT-004' $device 'disable-snmp' 'yes' 'REVIEW'
foreach ($f in @('anti-virus','threats','wildfire')) {
    $key="update-$f-action"; $v=@(Field $device $key)
    if ($v.Count -eq 1 -and $v[0] -eq 'download-and-install') { Emit 'PA-UPD-001' $device 'PASS' "$f download-and-install explicitly configured" @($key) }
    elseif ($v.Count -eq 1 -and $v[0] -eq 'download-only') { Emit 'PA-UPD-001' $device 'REVIEW' "$f download-only; verify separate installation process" @($key) }
    else { Emit 'PA-UPD-001' $device 'REVIEW' "$f installation action absent, ambiguous or unsupported" @($key) }
    $key="update-$f-frequency"; $v=@(Field $device $key)
    if ($v.Count -eq 1 -and $v[0] -match '^[a-z-]+$') { Emit 'PA-UPD-002' $device 'REVIEW' "$f recurrence: $($v[0]); validate interval and update success" @($key) }
    else { Emit 'PA-UPD-002' $device 'REVIEW' "$f recurrence not established" @($key) }
}
Check-YesNo 'PA-HA-001' $device 'ha-enabled' 'yes' 'REVIEW'
foreach ($e in $entities.Values) {
    switch -Regex ($e.Kind) {
        '/security$' {
            if (One $e 'disabled' 'yes') { Emit 'PA-POL-006' $e 'REVIEW' 'Rule explicitly disabled' @('disabled'); continue }
            if (@(Field $e 'disabled').Count -gt 1) { Emit 'PA-POL-006' $e 'NOT ASSESSED' 'Conflicting disabled values; rule checks skipped' @('disabled'); continue }
            if (!@(Field $e 'description').Count) { Emit 'PA-POL-005' $e 'REVIEW' 'No description observed' @('description') }
            else { Emit 'PA-POL-005' $e 'PASS' 'Description present; quality not assessed' @('description') }
            if (! (One $e 'action' 'allow')) {
                if (!@(Field $e 'action').Count -or @(Field $e 'action').Count -gt 1) { Emit 'PA-POL-001' $e 'NOT ASSESSED' 'Allow/deny action not established' @('action') }
                continue
            }
            $keys=@('source','destination','application','service'); $broad=@($keys | Where-Object { Has $e $_ 'any' }).Count
            if ($broad -eq 4 -and !(Has $e 'negate-source' 'yes') -and !(Has $e 'negate-destination' 'yes')) { Emit 'PA-POL-001' $e 'FAIL' 'Literal any in all four traffic match fields; zone, user, category and schedule restrictions may still apply' ($keys+@('action','negate-source','negate-destination')) }
            elseif (@($keys | Where-Object { !@(Field $e $_).Count }).Count -gt 0) { Emit 'PA-POL-001' $e 'REVIEW' 'One or more match fields absent; scope not established' $keys }
            else { Emit 'PA-POL-001' $e 'REVIEW' 'Not an explicit four-field any pattern; effective scope not assessed' $keys }
            Check-Wildcard 'PA-POL-002' $e 'application'
            Check-Wildcard 'PA-POL-003' $e 'service'
            if ((Has $e 'from' 'any') -or (Has $e 'to' 'any')) { Emit 'PA-POL-004' $e 'REVIEW' 'At least one zone uses literal any' @('from','to') }
            elseif (@(Field $e 'from').Count -and @(Field $e 'to').Count) { Emit 'PA-POL-004' $e 'PASS' 'Explicit zone names observed' @('from','to') }
            else { Emit 'PA-POL-004' $e 'REVIEW' 'Zone scope not established' @('from','to') }
            if ($ExternalZone.Count -and ((Has $e 'from' 'any') -or @(Field $e 'from' | Where-Object { $ExternalZone -contains $_ }).Count) -and (Has $e 'source' 'any') -and !(Has $e 'negate-source' 'yes')) { Emit 'PA-POL-007' $e 'REVIEW' 'Allow rule matches a nominated external zone or wildcard and literal any source' @('from','source','action') }
            $profileKeys=@($e.Fields.Keys | Where-Object { $_ -like 'profile-*' })
            if (@($profileKeys | Where-Object { @(Field $e $_ | Where-Object { $_ -notin @('none','') }).Count }).Count) { Emit 'PA-THR-001' $e 'PASS' 'Explicit profile reference observed; effectiveness not assessed' $profileKeys }
            else { Emit 'PA-THR-001' $e 'REVIEW' 'No explicit profile reference observed; verify effective inspection' @() }
            if (@(Field $e 'profile-group').Count) { Emit 'PA-THR-002' $e 'REVIEW' 'Profile group referenced; group membership and actions not resolved' @('profile-group') }
            elseif (@('virus','spyware','vulnerability' | Where-Object { @(Field $e "profile-$_").Count }).Count -eq 3) { Emit 'PA-THR-002' $e 'PASS' 'All three core direct profile references observed; actions not assessed' @('profile-virus','profile-spyware','profile-vulnerability') }
            else { Emit 'PA-THR-002' $e 'REVIEW' 'One or more core direct profile references not observed' @('profile-virus','profile-spyware','profile-vulnerability') }
            Check-YesNo 'PA-LOG-001' $e 'log-end' 'yes'
            if (@(Field $e 'log-setting').Count -eq 1 -and !(Has $e 'log-setting' 'none')) { Emit 'PA-LOG-002' $e 'PASS' 'Log forwarding reference observed; destination and delivery not validated' @('log-setting') }
            else { Emit 'PA-LOG-002' $e 'REVIEW' 'No unambiguous forwarding reference observed' @('log-setting') }
        }
        '/default-security-rules$' { Check-YesNo 'PA-LOG-003' $e 'log-end' 'yes' }
        '/nat$' {
            if (!(One $e 'disabled' 'yes') -and ((Has $e 'destination-translation' 'present') -or (Has $e 'dynamic-destination-translation' 'present'))) {
                if (Has $e 'source' 'any') { Emit 'PA-NAT-001' $e 'REVIEW' 'Destination translation and literal any source observed; not proof of Internet exposure' @('source','from','destination-translation','dynamic-destination-translation') }
                else { Emit 'PA-NAT-001' $e 'REVIEW' 'Destination translation observed; verify effective source scope and matching security policy' @('source','destination-translation','dynamic-destination-translation') }
            }
        }
        '^Zone$' {
            if (@(Field $e 'zone-protection-profile').Count -eq 1 -and !(Has $e 'zone-protection-profile' 'none')) { Emit 'PA-ZON-001' $e 'PASS' 'Zone protection reference observed; settings not validated' @('zone-protection-profile') }
            else { Emit 'PA-ZON-001' $e 'REVIEW' 'No unambiguous zone protection reference observed' @('zone-protection-profile') }
        }
        '^ManagementProfile$' {
            foreach ($f in @('http','telnet')) { Check-YesNo 'PA-MGT-005' $e $f 'no' }
            if (@('http','https','telnet','ssh','snmp' | Where-Object { Has $e $_ 'yes' }).Count) { Check-Restriction 'PA-MGT-006' $e }
            else { Emit 'PA-MGT-006' $e 'REVIEW' 'Administrative services not explicitly enabled in parsed fields; verify effective profile and attachment' @('http','https','telnet','ssh','snmp') }
        }
        '^IKEGateway$' {
            if (One $e 'version' 'ikev2') { Emit 'PA-VPN-001' $e 'PASS' 'IKEv2-only setting observed' @('version') }
            elseif ((Has $e 'version' 'ikev1') -or (Has $e 'version' 'ikev2-preferred')) { Emit 'PA-VPN-001' $e 'REVIEW' 'IKEv1 permitted by configured version' @('version') }
            else { Emit 'PA-VPN-001' $e 'REVIEW' 'IKE version not established' @('version') }
        }
        '^(ike|ipsec)-crypto-profiles$' {
            foreach ($spec in @(@('PA-VPN-002','encryption','esp-encryption','^(des|3des|null)$'),@('PA-VPN-003','hash','esp-authentication','^(md5|sha1|sha-1)$'),@('PA-VPN-004','dh-group','dh-group','^group(1|2|5)$'))) {
                $id=$spec[0]; $keys=@(@($spec[1],$spec[2]) | Select-Object -Unique); $v=@(foreach ($k in $keys) { Field $e $k }); if ($id -eq 'PA-VPN-003') { $keys+= 'ah-authentication'; $v+=@(Field $e 'ah-authentication') }
                if (@($v | Where-Object { $_ -match $spec[3] }).Count) { Emit $id $e 'REVIEW' 'Legacy algorithm or group explicitly present; check profile use and peer compatibility' $keys }
                elseif ($v.Count) { Emit $id $e 'PASS' 'No listed legacy tokens observed; full cryptographic strength not assessed' $keys }
                else { Emit $id $e 'REVIEW' 'Algorithm or group not established' $keys }
            }
        }
    }
}
if (!$ExternalZone.Count) { Emit 'PA-POL-007' $device 'NOT ASSESSED' 'No external zone names supplied; use -ExternalZone with verified names' @() }
foreach ($id in @('PA-OPS-001','PA-OPS-002','PA-OPS-003','PA-OPS-004','PA-OPS-005','PA-OPS-006','PA-OPS-007')) { Emit $id $device 'NOT ASSESSED' 'Requires additional effective configuration or operational evidence' @('panorama-reference') }
foreach ($id in $catalog.Keys) { if (!@($results | Where-Object CheckId -eq $id).Count) { Emit $id $device 'NOT ASSESSED' 'No applicable supported entity observed; absence is not proof the feature is unused' @() } }
$null=New-Item -ItemType Directory -Path $root -Force
function Export-SafeCsv($Rows,$Path) {
    $Rows | ForEach-Object { $r=[ordered]@{}; foreach ($p in $_.PSObject.Properties) { $v=$p.Value; if ($v -is [string] -and $v -match '^\s*[=+@-]') { $v="'"+$v }; $r[$p.Name]=$v }; [pscustomobject]$r } | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}
Export-SafeCsv $catalog.Values (Join-Path $root 'check-catalog.csv')
Export-SafeCsv $results (Join-Path $root 'assessment-results.csv')
$findings=@($results | Where-Object Outcome -in @('FAIL','REVIEW') | Sort-Object @{Expression={switch ($_.Outcome) {'FAIL'{0} default{1}}}},@{Expression={switch ($_.Priority) {'High'{0} 'Medium'{1} default{2}}}},CheckId,Scope,Target)
if ($findings.Count) { Export-SafeCsv $findings (Join-Path $root 'findings.csv') }
if ($coverage.Count) { Export-SafeCsv $coverage (Join-Path $root 'parser-coverage.csv') }
# Mermaid overview of explicitly observed allow policy relationships, not effective reachability.
function SafeLabel([string]$s) { return (($s -replace '[^\p{L}\p{N} ._:/;,@=+()\-]',' ') -replace '\s+',' ').Trim() }
$edges=@(foreach ($e in $entities.Values) { if ($e.Kind -match '/security$' -and (One $e 'action' 'allow') -and !(Has $e 'disabled' 'yes') -and @(Field $e 'disabled').Count -le 1) { foreach ($f in @(Field $e 'from')) { foreach ($t in @(Field $e 'to')) { [pscustomobject]@{Scope=$e.Scope;From=$f;To=$t} } } } })
$graph=New-Object 'System.Collections.Generic.List[string]'; $graph.Add('flowchart LR'); $nodes=@{}
foreach ($g in @($edges | Group-Object Scope,From,To)) {
    $r=$g.Group[0]; $a="$($r.Scope)/$($r.From)"; $b="$($r.Scope)/$($r.To)"
    foreach ($k in @($a,$b)) { if (!$nodes.ContainsKey($k)) { $n='n'+($nodes.Count+1); $nodes[$k]=$n; $graph.Add(('    {0}["{1}"]' -f $n,(SafeLabel $k))) } }
    $graph.Add(('    {0} -->|{1} observed allow rules| {2}' -f $nodes[$a],$g.Count,$nodes[$b]))
}
if (!$nodes.Count) { $graph.Add('    empty["No supported allow rule zone pairs observed"]') }
$graph.ToArray() | Set-Content -LiteralPath (Join-Path $root 'zone-policy.mmd') -Encoding UTF8
@('# Observed zone policy relationships','','Configured allows only. No rule-order, negation, routing or effective reachability analysis. any is a wildcard. Unscoped rules are kept separate from named vsys.','','```mermaid')+$graph.ToArray()+@('```') | Set-Content -LiteralPath (Join-Path $root 'zone-policy.md') -Encoding UTF8
$md=New-Object 'System.Collections.Generic.List[string]'
$md.Add('# PAN-OS security assessment'); $md.Add(''); $md.Add('Baseline version: 1.0.1'); $md.Add('Input SHA256: '+(Get-FileHash -LiteralPath $inputFile.FullName -Algorithm SHA256).Hash); $md.Add('Generated UTC: '+[DateTime]::UtcNow.ToString('u')); $md.Add(''); $md.Add('## Outcomes'); $md.Add('| Outcome | Instances |'); $md.Add('|---|---:|')
foreach ($s in @('PASS','FAIL','REVIEW','NOT ASSESSED','NOT APPLICABLE')) { $md.Add("| $s | $(@($results | Where-Object Outcome -eq $s).Count) |") }
$md.Add(''); $md.Add('Counts represent check instances, not unique controls. No compliance score is calculated. PASS only refers to the narrow observed test.'); $md.Add(''); $md.Add('## Parser coverage'); $md.Add("- Set commands: $($stats.Set)"); $md.Add("- Mapped: $($stats.Mapped)"); $md.Add("- Other commands: $($stats.Other)"); $md.Add("- Malformed: $($stats.Malformed)"); $md.Add("- Non-set lines: $($stats.NonSet)"); $md.Add('Unmapped lines may be valid but outside this baseline. Source line numbers are physical text-file lines.'); $md.Add(''); $md.Add('## Review files'); $md.Add('- [Check catalogue](check-catalog.csv)'); $md.Add('- [All assessment results](assessment-results.csv)'); if ($findings.Count) { $md.Add('- [Findings and review candidates](findings.csv)') }; if ($coverage.Count) { $md.Add('- [Parser coverage](parser-coverage.csv)') }; $md.Add('- [Zone policy diagram](zone-policy.md)'); $md.Add(''); $md.Add('## Limitations'); $md.Add('Local CLI set snapshot only. No live connection, effective policy reconstruction, default inference, profile quality assessment, Panorama inheritance, object expansion, rule-order or runtime verification. Missing settings are review items, not automatic failures. Device and profile references are not proof of exposure. Explicitly verify source export completeness, firmware, licences and business context. The output contains sensitive rule and zone names; keep it restricted.'); $md.Add(''); $md.Add('## Baseline references'); $md.Add('- https://docs.paloaltonetworks.com/best-practices/security-policy-best-practices/security-policy-best-practices/deploy-security-policy-best-practices/security-policy-rule-best-practices'); $md.Add('- https://docs.paloaltonetworks.com/ngfw/networking/configure-interfaces/use-interface-management-profiles-to-restrict-access'); $md.Add('- https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/define-cryptographic-profiles/define-ike-crypto-profiles'); $md.Add('Local heuristic baseline, not an official Palo Alto BPA or CIS benchmark implementation.')
$md.ToArray() | Set-Content -LiteralPath (Join-Path $root 'README.md') -Encoding UTF8
Write-Host "Assessment written to $root. Open README.md."
