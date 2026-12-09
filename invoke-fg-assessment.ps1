#requires -Version 5.1
<#
.SYNOPSIS
    Offline FortiOS CLI backup assessment and Mermaid diagram generator.
.DESCRIPTION
    Parses config/edit/set/next/end blocks, including global and VDOM contexts.
    Produces allowlisted inventories, assessment results, evidence and diagrams.
    Does not connect to a firewall, execute configuration commands or change settings.
.EXAMPLE
    .\Invoke-FortiGateAssessment.ps1 -ConfigPath .\fortigate.conf -OutputPath .\FortiGate-Assessment -ExternalInterface wan1,wan2
.NOTES
    Use an unencrypted configuration backup, preferably including defaults.
    ExternalInterface accepts names or VDOM/name. Explicit WAN roles are also used.
    Outputs contain sensitive network information. Keep them in restricted storage.
    This is a heuristic baseline, not a certified CIS audit or vulnerability scanner.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConfigPath,
    [string]$OutputPath = (Join-Path (Get-Location) 'FortiGate-Assessment'),
    [string[]]$ExternalInterface = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = Get-Item -LiteralPath $ConfigPath
if ($source.PSIsContainer) { throw 'ConfigPath must be a file.' }
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if (Test-Path -LiteralPath $out) {
    if (!(Test-Path -LiteralPath $out -PathType Container) -or @(Get-ChildItem -LiteralPath $out -Force).Count) { throw 'OutputPath must be new or empty.' }
}
$nodes = New-Object 'System.Collections.Generic.List[object]'
$stack = New-Object 'System.Collections.Generic.List[object]'
$issues = New-Object 'System.Collections.Generic.List[object]'
$results = New-Object 'System.Collections.Generic.List[object]'
$catalog = [ordered]@{}
$header = ''; $lineNo = 0; $pending = ''; $start = 0
# Lexical tokenization only. Quoted strings can contain spaces, escaped quotes and newlines.
function Tokens([string]$s) {
    $p = '"(?:\\[\s\S]|[^"\\])*"|[^\s"]+'
    $pos = 0
    foreach ($m in [regex]::Matches($s,$p)) {
        if ($s.Substring($pos,$m.Index-$pos).Trim()) { throw 'Malformed token.' }
        $pos = $m.Index+$m.Length; $t = $m.Value
        if ($t.StartsWith('"')) { $t = $t.Substring(1,$t.Length-2) -replace '\\(["\\])','$1' }
        $t
    }
    if ($s.Substring($pos).Trim()) { throw 'Malformed trailing token.' }
}
function New-Node($type,$section,$name,$scope,$depth,$line) {
    [pscustomobject]@{Type=$type; Section=$section; Name=$name; Scope=$scope; Depth=$depth; Line=$line; Fields=@{}; Lines=@{}}
}
function Value($n,[string]$k) { if ($n.Fields.ContainsKey($k)) { $n.Fields[$k] } }
function Str($n,[string]$k) { return (@(Value $n $k) -join ' ') }
function Has($n,[string]$k,[string]$v) { return (@(Value $n $k) -contains $v) }
function Exists($n,[string]$k) { return $n.Fields.ContainsKey($k) }
function Evidence($n,[string[]]$keys) {
    $e = foreach ($k in $keys) { if (Exists $n $k) { "${k}=$(Str $n $k)" } }
    return (@($e) -join '; ')
}
function Read-Statement([string]$s,[int]$ln) {
    $t = @(Tokens $s); if (!$t.Count) { return }
    $cmd = $t[0].ToLowerInvariant()
    $top = if ($stack.Count) { $stack[$stack.Count-1] } else { $null }
    switch ($cmd) {
        'config' {
            if ($t.Count -lt 2) { throw "Empty config at line $ln" }
            $section = $t[1..($t.Count-1)] -join ' '
            $scope = 'root'; $depth = 0
            if ($null -ne $top) { $scope = $top.Scope; $depth = $top.Depth }
            if ($section -eq 'global' -and !$stack.Count) { $scope = 'global' }
            elseif ($section -eq 'vdom' -and !$stack.Count) { $scope = 'vdom-container' }
            else { $depth++ }
            $n = New-Node 'config' $section '' $scope $depth $ln
            $stack.Add($n); $nodes.Add($n)
        }
        'edit' {
            if ($null -eq $top -or $top.Type -ne 'config' -or $t.Count -ne 2) { throw "Unexpected edit at line $ln" }
            $scope = $top.Scope
            if ($top.Section -eq 'vdom' -and $top.Depth -eq 0) { $scope = $t[1] }
            $n = New-Node 'edit' $top.Section $t[1] $scope $top.Depth $ln
            $stack.Add($n); $nodes.Add($n)
        }
        'next' {
            if ($null -eq $top -or $top.Type -ne 'edit') { throw "Unexpected next at line $ln" }
            $stack.RemoveAt($stack.Count-1)
        }
        'end' {
            if ($null -eq $top -or $top.Type -ne 'config') { throw "Unexpected end at line $ln (missing next?)" }
            $stack.RemoveAt($stack.Count-1)
        }
        {$_ -in @('set','unset','append','unselect','select','clear')} {
            if ($null -eq $top -or $t.Count -lt 2) { throw "Unexpected field command at line $ln" }
            $k = $t[1]; $v = @(); if ($t.Count -gt 2) { $v = @($t[2..($t.Count-1)]) }
            switch ($cmd) {
                'set' { $top.Fields[$k] = $v }
                'unset' { $top.Fields.Remove($k) | Out-Null }
                'clear' { $top.Fields[$k] = @() }
                'select' { $top.Fields[$k] = $v }
                'append' { $top.Fields[$k] = @(@(Value $top $k) + $v | Select-Object -Unique) }
                'unselect' { $top.Fields[$k] = @(Value $top $k | Where-Object { $_ -notin $v }) }
            }
            $top.Lines[$k] = $ln
        }
        default { throw "Unsupported command at line $ln. Supply a configuration snapshot, not a CLI command history." }
    }
}
# Stream lines; odd unescaped quote count means a multiline value is still open.
foreach ($raw in [System.IO.File]::ReadLines($source.FullName)) {
    $lineNo++
    if (!$pending) {
        $s = $raw.Trim().TrimStart([char]0xFEFF)
        if (!$s) { continue }
        if ($s.StartsWith('#')) { if ($s -match '^#config-version=') { $header = $s }; continue }
        $start = $lineNo; $pending = $s
    } else { $pending += "`n$raw" }
    $quotes = @([regex]::Matches($pending,'\\[\s\S]|"') | Where-Object { $_.Value -eq '"' }).Count
    if (($quotes % 2) -ne 0) { continue }
    Read-Statement $pending $start; $pending = ''
}
if ($pending -or $stack.Count) { throw 'Configuration is incomplete or has unclosed quotes/blocks. No assessment generated.' }
if (!$nodes.Count) { throw 'No FortiOS config blocks detected. Use a plaintext CLI backup.' }
$duplicateEntries = @($nodes | Where-Object { $_.Depth -eq 1 -and $_.Type -eq 'edit' } | Group-Object Scope,Section,Name | Where-Object Count -gt 1)
if ($duplicateEntries.Count) { throw 'Repeated top-level entries detected. Supply a single configuration snapshot, not merged backups or a command history.' }
# Only direct top-level tables/settings, not nested subtable rows with identical names.
function Rows([string]$section) { $nodes | Where-Object { $_.Depth -eq 1 -and $_.Section -eq $section -and $_.Type -eq 'edit' } }
function Settings([string]$section) { $nodes | Where-Object { $_.Depth -eq 1 -and $_.Section -eq $section -and $_.Type -eq 'config' } }
$interfaces = @(Rows 'system interface'); $zones = @(Rows 'system zone'); $policies = @(Rows 'firewall policy')
$routes = @(Rows 'router static'); $vips = @(Rows 'firewall vip'); $vipGroups = @(Rows 'firewall vipgrp')
$p1 = @(Rows 'vpn ipsec phase1-interface'); $p2 = @(Rows 'vpn ipsec phase2-interface'); $admins = @(Rows 'system admin')
$addresses = @(Rows 'firewall address'); $groups = @(Rows 'firewall addrgrp'); $services = @(Rows 'firewall service custom'); $serviceGroups = @(Rows 'firewall service group')
$local = @(Rows 'firewall local-in-policy'); $globals = @(Settings 'system global'); $ha = @(Settings 'system ha')
$settings = @(Settings 'system settings'); $ssl = @(Settings 'vpn ssl settings')
$profileGroups = @(Rows 'firewall profile-group'); $pools = @(Rows 'firewall ippool'); $central = @(Rows 'firewall central-snat-map')
$profileSections = @('antivirus profile','ips sensor','webfilter profile','application list','dnsfilter profile','firewall ssl-ssh-profile','file-filter profile')
$profiles = @(foreach ($s in $profileSections) { Rows $s })
function Scope($n) { if ($n.Section -eq 'system interface') { if (Str $n 'vdom') { return (Str $n 'vdom') }; if ($n.Scope -eq 'global') { return 'unassigned-interface-scope' } }; return $n.Scope }
function External($scope,[string]$name) {
    if ($name -in $ExternalInterface -or "$scope/$name" -in $ExternalInterface) { return $true }
    foreach ($i in $interfaces) { if ((Scope $i) -eq $scope -and $i.Name -eq $name -and (Has $i 'role' 'wan')) { return $true } }
    foreach ($z in $zones) { if ($z.Scope -eq $scope -and $z.Name -eq $name) { foreach ($m in @(Value $z 'interface')) { if ($m -in $ExternalInterface -or "$scope/$m" -in $ExternalInterface -or @($interfaces | Where-Object { (Scope $_) -eq $scope -and $_.Name -eq $m -and (Has $_ 'role' 'wan') }).Count) { return $true } } } }
    return $false
}
function Register($id,$domain,$title,$priority,$remediation) {
    $catalog[$id] = [pscustomobject]@{CheckID=$id; Domain=$domain; Check=$title; Priority=$priority; Recommendation=$remediation}
}
function Result($id,$n,$status,$evidence,[string[]]$keys=@()) {
    $c = $catalog[$id]; $lines = @($n.Line; foreach ($k in $keys) { if ($n.Lines.ContainsKey($k)) { $n.Lines[$k] } })
    $results.Add([pscustomobject]@{CheckID=$id; Domain=$c.Domain; Check=$c.Check; Priority=$c.Priority; Outcome=$status; Scope=(Scope $n); Section=$n.Section; Item=$n.Name; Lines=(($lines | Sort-Object -Unique) -join ','); Evidence=$evidence; Recommendation=$c.Recommendation})
}
function State($n,$k,$good,$bad) { if (!(Exists $n $k)) { return 'NOT ASSESSED' }; if (Has $n $k $good) { return 'PASS' }; if (Has $n $k $bad) { return 'FAIL' }; return 'REVIEW' }
function CheckState($id,$n,$k,$good,$bad) { Result $id $n (State $n $k $good $bad) (Evidence $n @($k)) @($k) }
function CheckList($id,$n,$k,[string[]]$bad) {
    $v = @(Value $n $k); $status = if (!$v.Count) {'NOT ASSESSED'} elseif (@($v | Where-Object { $_ -in $bad }).Count) {'FAIL'} else {'PASS'}
    Result $id $n $status (Evidence $n @($k)) @($k)
}
# Fixed catalogue. Priorities are assessment priorities, not CVSS or verified vulnerabilities.
Register FG-MGT-001 Management 'Plaintext HTTP or Telnet on interface' High 'Remove plaintext management protocols; use a restricted HTTPS/SSH management network.'
Register FG-MGT-002 Management 'Management access on external interface' High 'Remove public management access where possible; verify trusted hosts and local-in ACLs.'
Register FG-MGT-003 Management 'Administrator trusted hosts' High 'Restrict administrator logins to approved management networks; verify IPv4 and IPv6 restrictions.'
Register FG-MGT-004 Management 'Administrator MFA' High 'Verify MFA for every interactive administrator, including remote authentication providers.'
Register FG-MGT-005 Management 'Strong cryptography' High 'Enable strong-crypto after compatibility review.'
Register FG-MGT-006 Management 'Legacy HTTPS administration TLS' High 'Restrict HTTPS administration to supported TLS 1.2/1.3.'
Register FG-MGT-007 Management 'Default administrator account name' Medium 'Review default admin account exposure and approved break-glass arrangements.'
Register FG-MGT-008 Management 'Administrator idle timeout' Medium 'Review timeout against organisational policy; baseline maximum 15 minutes.'
Register FG-MGT-009 Management 'Local-in policy evidence' Medium 'Review ordered local-in policy, management service restrictions and IPv6 coverage.'
Register FG-MGT-010 Management 'SNMP on external interface' High 'Verify SNMPv3, trusted managers and local-in restrictions; remove unnecessary access.'
Register FG-POL-001 Policy 'All source, destination and services' High 'Restrict addresses and services to documented business requirements.'
Register FG-POL-002 Policy 'All services permitted' Medium 'Replace ALL with required services or controlled application access.'
Register FG-POL-003 Policy 'Any source or destination interface' High 'Limit ingress and egress interface/zone scope.'
Register FG-POL-004 Policy 'Broad external ingress' High 'Review source/destination restrictions, authentication and published services.'
Register FG-POL-005 Policy 'Missing policy description' Low 'Document purpose, owner, change reference and review date.'
Register FG-POL-006 Policy 'Disabled policy' Low 'Confirm retention reason or remove via change control.'
Register FG-POL-007 Policy 'Duplicate configured match' Medium 'Review earlier rule, identities, negation, ISDB and advanced matching before removal.'
Register FG-THR-001 Threat 'UTM disabled on accept policy' High 'Apply suitable security profiles or record an approved exception.'
Register FG-THR-002 Threat 'IPS profile attachment' Medium 'Review IPS profile/group assignment, coverage and exceptions.'
Register FG-THR-003 Threat 'Antivirus profile attachment' Medium 'Review antivirus profile/group assignment and traffic applicability.'
Register FG-THR-004 Threat 'SSL inspection configuration' Medium 'Review inspection profile, encrypted traffic coverage, privacy and exclusions.'
Register FG-LOG-001 Logging 'Forward policy logging' Medium 'Enable appropriate session logging; use all where justified by audit requirements.'
Register FG-LOG-002 Logging 'Remote log destination' High 'Verify central logging, retention, alerting and delivery.'
Register FG-SEG-001 Segmentation 'Zone intra-zone traffic' Medium 'Review same-zone traffic; use deny and explicit policies where segmentation requires it.'
Register FG-NAT-001 NAT 'VIP exposed on all interfaces' High 'Restrict VIP binding and validate matching inbound security policy.'
Register FG-NAT-002 NAT 'VIP without explicit port forwarding' Medium 'Review full-address NAT and permitted inbound services; VIP alone does not permit traffic.'
Register FG-NAT-003 NAT 'VIP used by broad-source allow rule' High 'Validate external reachability and restrict sources for published services where feasible.'
Register FG-VPN-001 VPN 'IKE version' Medium 'Prefer IKEv2 where compatible; review IKEv1 exceptions.'
Register FG-VPN-002 VPN 'Legacy IPsec proposal' High 'Remove DES, 3DES, MD5 and review SHA1; use approved modern suites.'
Register FG-VPN-003 VPN 'Weak Diffie-Hellman groups' High 'Use approved DH groups (e.g. 14 or stronger, or suitable ECDH).'
Register FG-VPN-004 VPN 'Phase 2 PFS' Medium 'Enable perfect forward secrecy where supported.'
Register FG-VPN-005 VPN 'SSL VPN enabled' High 'Validate software support, exposure, MFA, source restrictions and current advisories.'
Register FG-HA-001 Resilience 'High availability mode' Medium 'Confirm resilience requirements and actual HA health; standalone may be acceptable.'
Register FG-HA-002 Resilience 'HA monitored interfaces' Medium 'Validate interface monitoring and failover design.'
Register FG-OPS-001 Operations 'Firmware lifecycle and PSIRT' High 'Validate exact model/build against current Fortinet PSIRT and lifecycle data.'
Register FG-OPS-002 Operations 'Threat intelligence and updates' High 'Verify FortiGuard entitlements, signature age and update success.'
Register FG-OPS-003 Operations 'Backups and restore evidence' Medium 'Verify encrypted backups, retention and restore testing.'
Register FG-OPS-004 Operations 'Operational policy evidence' Medium 'Collect hit counts, active routes, VPN status and logs; validate actual reachability.'
Register FG-OPS-005 Operations 'Security profile effectiveness' High 'Review nested profile settings, overrides, block actions and inspection exceptions.'
Register FG-OPS-006 Operations 'Unsupported policy families' High 'Review IPv6, NGFW policy mode, proxy policy and other policy families separately.'
foreach ($i in $interfaces) {
    CheckList FG-MGT-001 $i 'allowaccess' @('http','telnet')
    $a = @(Value $i 'allowaccess'); $ext = External (Scope $i) $i.Name
    $status = if (!$a.Count) {'NOT ASSESSED'} elseif (!@($a | Where-Object { $_ -in @('http','https','ssh','telnet') }).Count) {'PASS'} elseif ($ext) {'REVIEW'} else {'NOT ASSESSED'}
    Result FG-MGT-002 $i $status (Evidence $i @('role','allowaccess')) @('role','allowaccess')
    $status = if (!$a.Count) {'NOT ASSESSED'} elseif ('snmp' -notin $a) {'PASS'} elseif ($ext) {'REVIEW'} else {'NOT ASSESSED'}
    Result FG-MGT-010 $i $status (Evidence $i @('role','allowaccess')) @('role','allowaccess')
}
foreach ($a in $admins) {
    $keys = @(1..10 | ForEach-Object { "trusthost$_"; "ip6-trusthost$_" }); $present = @($keys | Where-Object { Exists $a $_ })
    $restricted = @($present | Where-Object { (Str $a $_) -notin @('0.0.0.0 0.0.0.0','0.0.0.0/0','::/0',':: 0','::','') })
    $state = if ($restricted.Count) {'REVIEW'} elseif ($present.Count) {'REVIEW'} else {'NOT ASSESSED'}
    Result FG-MGT-003 $a $state (Evidence $a $present) $present
    $state = if (Has $a 'two-factor' 'disable') {'REVIEW'} elseif (Exists $a 'two-factor') {'REVIEW'} else {'NOT ASSESSED'}
    Result FG-MGT-004 $a $state (Evidence $a @('two-factor','remote-auth')) @('two-factor','remote-auth')
    Result FG-MGT-007 $a $(if ($a.Name -eq 'admin') {'REVIEW'} else {'PASS'}) 'Account name only; no credentials exported.'
}
foreach ($g in $globals) {
    CheckState FG-MGT-005 $g 'strong-crypto' 'enable' 'disable'
    CheckList FG-MGT-006 $g 'admin-https-ssl-versions' @('tlsv1','tlsv1-0','tlsv1-1','sslv3')
    $n = 0; $state = if ([int]::TryParse((Str $g 'admintimeout'),[ref]$n)) { if ($n -gt 15 -or $n -le 0) {'FAIL'} else {'PASS'} } else {'NOT ASSESSED'}
    Result FG-MGT-008 $g $state (Evidence $g @('admintimeout')) @('admintimeout')
}
$seen = @{}
foreach ($p in $policies) {
    $keys = @('srcintf','dstintf','srcaddr','dstaddr','service','action','status','schedule','srcaddr-negate','dstaddr-negate','service-negate','internet-service','internet-service-src','internet-service6','internet-service6-src','users','groups')
    if (Has $p 'status' 'disable') { Result FG-POL-006 $p 'REVIEW' 'status=disable' @('status'); continue }
    Result FG-POL-006 $p 'PASS' $(if (Exists $p 'status') {Evidence $p @('status')} else {'No explicit disable; standard policy status defaults to enable.'}) @('status')
    $accept = Has $p 'action' 'accept'; if (!$accept) { continue }
    # ISDB and negated matches are not treated as literal all-address matches.
    $special = @(@('srcaddr-negate','dstaddr-negate','service-negate','internet-service','internet-service-src','internet-service6','internet-service6-src') | Where-Object { Has $p $_ 'enable' })
    $srcAll = Has $p 'srcaddr' 'all'; $dstAll = Has $p 'dstaddr' 'all'; $svcAll = Has $p 'service' 'ALL'
    $complete = (Exists $p 'srcaddr') -and (Exists $p 'dstaddr') -and (Exists $p 'service')
    $state = if (@($special).Count -or !$complete) {'NOT ASSESSED'} elseif ($srcAll -and $dstAll -and $svcAll) {'FAIL'} else {'PASS'}
    Result FG-POL-001 $p $state (Evidence $p $keys) $keys
    $state = if (@($special).Count -or !(Exists $p 'service')) {'NOT ASSESSED'} elseif ($svcAll) {'REVIEW'} else {'PASS'}
    Result FG-POL-002 $p $state (Evidence $p @('service','service-negate','internet-service')) @('service','service-negate','internet-service')
    $state = if (!(Exists $p 'srcintf') -or !(Exists $p 'dstintf')) {'NOT ASSESSED'} elseif ((Has $p 'srcintf' 'any') -or (Has $p 'dstintf' 'any')) {'REVIEW'} else {'PASS'}
    Result FG-POL-003 $p $state (Evidence $p @('srcintf','dstintf')) @('srcintf','dstintf')
    $external = @((Value $p 'srcintf') | Where-Object { External $p.Scope $_ }).Count -gt 0
    $state = if ($external -and !@($special).Count -and $srcAll) {'REVIEW'} else {'NOT ASSESSED'}
    Result FG-POL-004 $p $state (Evidence $p @('srcintf','srcaddr','dstaddr','service')) @('srcintf','srcaddr','dstaddr','service')
    $state = if ((Str $p 'comments').Trim()) {'PASS'} else {'REVIEW'}
    Result FG-POL-005 $p $state 'Comment presence only; content omitted.' @('comments')
    $match = @($p.Scope; foreach ($k in $keys) { "$k=$(@(Value $p $k | Sort-Object) -join [char]31)" }) -join [char]30
    if ($seen.ContainsKey($match)) { Result FG-POL-007 $p 'REVIEW' "Same selected match fields as earlier policy $($seen[$match]); not proven shadowed." $keys } else { $seen[$match] = $p.Name; Result FG-POL-007 $p 'PASS' 'No earlier identical selected match fields.' $keys }
    CheckState FG-THR-001 $p 'utm-status' 'enable' 'disable'
    foreach ($pair in @(@('FG-THR-002','ips-sensor'),@('FG-THR-003','av-profile'),@('FG-THR-004','ssl-ssh-profile'))) {
        $k = $pair[1]; $val = Str $p $k
        $state = if (!(Has $p 'utm-status' 'enable')) {'NOT ASSESSED'} elseif (Has $p 'profile-type' 'group') {'REVIEW'} elseif (!$val -or $val -eq 'no-inspection') {'REVIEW'} elseif ($k -eq 'ssl-ssh-profile') {'REVIEW'} else {'PASS'}
        Result $pair[0] $p $state (Evidence $p @('utm-status','profile-type','profile-group',$k)) @('utm-status','profile-type','profile-group',$k)
    }
    $state = switch (Str $p 'logtraffic') { 'all' {'PASS'} 'disable' {'FAIL'} 'utm' {'REVIEW'} default {'NOT ASSESSED'} }
    Result FG-LOG-001 $p $state (Evidence $p @('logtraffic')) @('logtraffic')
    $vn = @($vips | Where-Object { $_.Scope -eq $p.Scope } | ForEach-Object { $_.Name }) + @($vipGroups | Where-Object { $_.Scope -eq $p.Scope } | ForEach-Object { $_.Name })
    if ($srcAll -and !@($special).Count -and @((Value $p 'dstaddr') | Where-Object { $_ -in $vn }).Count) { Result FG-NAT-003 $p 'REVIEW' (Evidence $p @('srcaddr','dstaddr','srcintf','service')) @('srcaddr','dstaddr','srcintf','service') }
}
foreach ($z in $zones) { Result FG-SEG-001 $z $(if (Has $z 'intrazone' 'allow') {'REVIEW'} elseif (Has $z 'intrazone' 'deny') {'PASS'} else {'NOT ASSESSED'}) (Evidence $z @('intrazone','interface')) @('intrazone','interface') }
foreach ($v in $vips) {
    Result FG-NAT-001 $v $(if (Has $v 'extintf' 'any') {'REVIEW'} elseif (Exists $v 'extintf') {'PASS'} else {'NOT ASSESSED'}) (Evidence $v @('extintf','extip','mappedip')) @('extintf','extip','mappedip')
    Result FG-NAT-002 $v $(if (Has $v 'portforward' 'disable') {'REVIEW'} elseif (Has $v 'portforward' 'enable') {'PASS'} else {'NOT ASSESSED'}) (Evidence $v @('portforward','extport','mappedport')) @('portforward','extport','mappedport')
}
foreach ($v in $p1) { Result FG-VPN-001 $v $(if (Has $v 'ike-version' '2') {'PASS'} elseif (Has $v 'ike-version' '1') {'REVIEW'} else {'NOT ASSESSED'}) (Evidence $v @('ike-version')) @('ike-version') }
foreach ($v in @($p1 + $p2)) {
    $proposal = Str $v 'proposal'; $state = if (!$proposal) {'NOT ASSESSED'} elseif ($proposal -match '(?i)(^|[-\s])(des|3des|md5)([-\s]|$)') {'FAIL'} elseif ($proposal -match '(?i)(^|[-\s])sha1([-\s]|$)') {'REVIEW'} else {'PASS'}
    Result FG-VPN-002 $v $state (Evidence $v @('proposal')) @('proposal')
    if ($v.Section -eq 'vpn ipsec phase2-interface' -and (Has $v 'pfs' 'disable')) { Result FG-VPN-003 $v 'NOT APPLICABLE' 'PFS explicitly disabled.' @('pfs') } else { CheckList FG-VPN-003 $v 'dhgrp' @('1','2','5') }
}
foreach ($v in $p2) { CheckState FG-VPN-004 $v 'pfs' 'enable' 'disable' }
foreach ($v in $ssl) { Result FG-VPN-005 $v $(if (Has $v 'status' 'disable') {'PASS'} else {'REVIEW'}) (Evidence $v @('status','source-interface','source-address','port','ssl-min-proto-ver')) @('status','source-interface','source-address','port','ssl-min-proto-ver') }
foreach ($h in $ha) {
    Result FG-HA-001 $h $(if ((Str $h 'mode') -in @('a-p','a-a')) {'PASS'} elseif (Has $h 'mode' 'standalone') {'REVIEW'} else {'NOT ASSESSED'}) (Evidence $h @('mode')) @('mode')
    if ((Str $h 'mode') -in @('a-p','a-a')) { Result FG-HA-002 $h $(if (Str $h 'monitor') {'PASS'} else {'REVIEW'}) (Evidence $h @('monitor')) @('monitor') }
}
$logSections = @('log syslogd setting','log syslogd2 setting','log syslogd3 setting','log syslogd4 setting','log fortianalyzer setting','log fortianalyzer2 setting','log fortianalyzer3 setting','log fortiguard setting')
$logs = @(foreach ($s in $logSections) { Settings $s })
foreach ($l in $logs) { if (Has $l 'status' 'enable') { Result FG-LOG-002 $l 'REVIEW' (Evidence $l @('status','server','mode','reliable')) @('status','server','mode','reliable') } }
$scopes = @(@($nodes | Where-Object { $_.Depth -eq 1 -and $_.Scope -notin @('global','vdom-container') } | ForEach-Object { $_.Scope }) + @($interfaces | ForEach-Object { Scope $_ }) | Sort-Object -Unique)
if (!$scopes.Count) { $scopes = @('root') }
foreach ($scope in $scopes) {
    $n = New-Node 'assessment' 'local-in review' '' $scope 0 0
    $count = @($local | Where-Object { $_.Scope -eq $scope }).Count
    Result FG-MGT-009 $n 'REVIEW' "$count explicit IPv4 local-in entries observed; defaults and effective exposure require validation."
}
$overall = New-Node 'assessment' 'device evidence' '' 'device' 0 0
Result FG-OPS-001 $overall 'NOT ASSESSED' 'Offline configuration only; firmware header is recorded in README.'
Result FG-OPS-002 $overall 'NOT ASSESSED' 'Entitlements and signature status are operational evidence.'
Result FG-OPS-003 $overall 'NOT ASSESSED' 'Backup schedule and restore tests not established by this export.'
Result FG-OPS-004 $overall 'NOT ASSESSED' 'No live routing, counters or runtime session evidence.'
Result FG-OPS-005 $overall 'REVIEW' "$($profiles.Count) profile definitions observed; nested effectiveness not evaluated."
$other = @($nodes | Where-Object { $_.Depth -eq 1 -and $_.Type -eq 'edit' -and $_.Section -in @('firewall policy6','firewall security-policy','firewall consolidated policy','firewall proxy-policy','firewall local-in-policy6','vpn ipsec phase1','vpn ipsec phase2') })
Result FG-OPS-006 $overall $(if ($other.Count) {'REVIEW'} else {'NOT ASSESSED'}) "$($other.Count) entries in separately assessed policy families. Absence does not prove non-use."
# Always include an outcome for every catalogued check; absence is not a pass.
foreach ($id in $catalog.Keys) { if (!@($results | Where-Object { $_.CheckID -eq $id }).Count) { Result $id $overall 'NOT ASSESSED' 'No applicable explicit evidence or matching entries observed.' } }
# Export only selected non-secret fields. Never serialize raw parsed configuration.
New-Item -ItemType Directory -Path $out -Force | Out-Null
$inv = Join-Path $out 'inventory'; $diag = Join-Path $out 'diagrams'
New-Item -ItemType Directory -Path $inv,$diag -Force | Out-Null
function SafeCell($v) { $s = [string]$v; if ($s -match '^\s*[=+\-@]') { return "'$s" }; return $s }
function ExportRows($data,[string]$path,[string[]]$columns) {
    $items = @($data)
    if (!$items.Count) { ($columns -join ',') | Set-Content -LiteralPath $path -Encoding UTF8; return }
    $items | ForEach-Object { $row = [ordered]@{}; foreach ($c in $columns) { $row[$c] = SafeCell $_.$c }; [pscustomobject]$row } | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
}
function Inventory($data,$file,[string[]]$fields) {
    $rows = @(foreach ($n in $data) { $r = [ordered]@{Scope=(Scope $n);Section=$n.Section;Name=$n.Name;Line=$n.Line}; foreach ($k in $fields) { $column = if ($k -eq 'name') {'PolicyName'} else {$k}; $r[$column] = Str $n $k }; [pscustomobject]$r })
    ExportRows $rows (Join-Path $inv $file) (@('Scope','Section','Name','Line') + @($fields | ForEach-Object { if ($_ -eq 'name') {'PolicyName'} else {$_} }))
}
Inventory $interfaces 'interfaces.csv' @('type','role','vdom','ip','mode','interface','vlanid','member','allowaccess','status','vrf')
Inventory $zones 'zones.csv' @('interface','intrazone')
Inventory $policies 'firewall-policies.csv' @('name','status','action','srcintf','dstintf','srcaddr','dstaddr','service','schedule','srcaddr-negate','dstaddr-negate','service-negate','internet-service','internet-service-src','nat','ippool','poolname','utm-status','profile-type','profile-group','av-profile','ips-sensor','webfilter-profile','application-list','dnsfilter-profile','ssl-ssh-profile','logtraffic','logtraffic-start')
Inventory $routes 'static-routes.csv' @('dst','gateway','device','distance','priority','status','vrf','sdwan-zone')
Inventory $vips 'virtual-ips.csv' @('type','extintf','extip','mappedip','portforward','protocol','extport','mappedport','src-filter')
Inventory $vipGroups 'vip-groups.csv' @('interface','member')
Inventory $pools 'ip-pools.csv' @('type','startip','endip')
Inventory $central 'central-snat.csv' @('srcintf','dstintf','orig-addr','dst-addr','nat-ippool','nat','protocol','status')
Inventory $p1 'ipsec-phase1.csv' @('interface','remote-gw','remotegw-ddns','type','ike-version','proposal','dhgrp','authmethod','dpd')
Inventory $p2 'ipsec-phase2.csv' @('phase1name','src-subnet','dst-subnet','src-name','dst-name','proposal','pfs','dhgrp')
Inventory $addresses 'addresses.csv' @('type','subnet','start-ip','end-ip','fqdn','associated-interface')
Inventory $groups 'address-groups.csv' @('member','exclude','exclude-member')
Inventory $services 'services.csv' @('protocol','tcp-portrange','udp-portrange','sctp-portrange','protocol-number')
Inventory $serviceGroups 'service-groups.csv' @('member')
Inventory $local 'local-in-policies.csv' @('intf','srcaddr','dstaddr','service','action','schedule','status')
Inventory $admins 'administrators.csv' @('accprofile','vdom','remote-auth','two-factor')
Inventory $profileGroups 'profile-groups.csv' @('av-profile','ips-sensor','webfilter-profile','application-list','dnsfilter-profile','ssl-ssh-profile')
Inventory $profiles 'security-profiles.csv' @('feature-set')
Inventory $logs 'logging.csv' @('status','server','port','mode','reliable')
Inventory $ha 'ha.csv' @('mode','group-id','monitor','hbdev','session-pickup')
Inventory $settings 'vdom-settings.csv' @('central-nat','ngfw-mode','opmode')
Inventory $ssl 'ssl-vpn.csv' @('status','source-interface','source-address','port','ssl-min-proto-ver')
Inventory $other 'unsupported-policy-entries.csv' @('action','status','srcintf','dstintf')
$cols = @('CheckID','Domain','Check','Priority','Outcome','Scope','Section','Item','Lines','Evidence','Recommendation')
ExportRows @($catalog.Values) (Join-Path $out 'check-catalog.csv') @('CheckID','Domain','Check','Priority','Recommendation')
ExportRows ($results.ToArray()) (Join-Path $out 'assessment-results.csv') $cols
ExportRows @($results | Where-Object { $_.Outcome -in @('FAIL','REVIEW') }) (Join-Path $out 'findings.csv') $cols
$coverage = @($nodes | Group-Object Scope,Section,Depth | ForEach-Object { $first = $_.Group[0]; [pscustomobject]@{Scope=$first.Scope; Section=$first.Section; Depth=$first.Depth; Blocks=$_.Count; FirstLine=$first.Line} })
ExportRows $coverage (Join-Path $out 'parser-coverage.csv') @('Scope','Section','Depth','Blocks','FirstLine')
# Mermaid: opaque node IDs, encoded labels, no executable click directives.
function Label([string]$s) { return ($s -replace '[\r\n\t]',' ' -replace '&','&amp;' -replace '"','&quot;' -replace '<','&lt;' -replace '>','&gt;' -replace '`','&#96;' -replace '\|','&#124;' -replace '#','&#35;') }
function Graph { return @{Ids=@{}; Lines=(New-Object 'System.Collections.Generic.List[string]'); Edges=@{}} }
function Node($g,$key,$label) { if (!$g.Ids.ContainsKey($key)) { $id = 'n' + ($g.Ids.Count+1); $g.Ids[$key] = $id; $g.Lines.Add(('    {0}["{1}"]' -f $id,(Label $label))) }; return $g.Ids[$key] }
function Edge($g,$a,$b,$label='') { $key = "$a/$b/$label"; if (!$g.Edges.ContainsKey($key)) { $g.Edges[$key]=$true; if ($label) { $g.Lines.Add(('    {0} -->|"{1}"| {2}' -f $a,(Label $label),$b)) } else { $g.Lines.Add("    $a --> $b") } } }
function WriteGraph($g,$name,$title,$note) {
    if (!$g.Lines.Count) { $g.Lines.Add('    empty["No matching configured entries observed"]') }
    $text = @('flowchart LR') + $g.Lines.ToArray()
    $text | Set-Content -LiteralPath (Join-Path $diag "$name.mmd") -Encoding UTF8
    @("# $title",'', $note,'','```mermaid') + $text + @('```') | Set-Content -LiteralPath (Join-Path $diag "$name.md") -Encoding UTF8
}
$index=0; $diagramIndex = New-Object 'System.Collections.Generic.List[string]'
foreach ($scope in $scopes) {
    $index++; $prefix = 'vdom-{0:D2}' -f $index
    $ii=@($interfaces | Where-Object { (Scope $_) -eq $scope }); $zz=@($zones | Where-Object Scope -eq $scope); $pp=@($policies | Where-Object Scope -eq $scope)
    $g=Graph; $fw=Node $g 'firewall' "FortiGate / $scope"
    foreach ($i in $ii) { $id=Node $g "if/$($i.Name)" "$($i.Name) | $(Str $i 'ip') | VLAN $(Str $i 'vlanid')"; Edge $g $fw $id; $parent=Str $i 'interface'; if ($parent) { Edge $g (Node $g "if/$parent" $parent) $id 'parent' }; foreach ($m in @(Value $i 'member')) { Edge $g $id (Node $g "if/$m" $m) 'member' } }
    foreach ($z in $zz) { $id=Node $g "zone/$($z.Name)" "Zone: $($z.Name)"; foreach ($m in @(Value $z 'interface')) { Edge $g $id (Node $g "if/$m" $m) 'member' } }
    WriteGraph $g "$prefix-01-topology" 'Interface and zone topology' 'Configured associations only, not physical links or interface state.'
    $g=Graph; $pairs=@{}
    foreach ($p in $pp) { if (!(Has $p 'action' 'accept') -or (Has $p 'status' 'disable')) { continue }; foreach ($a in @(Value $p 'srcintf')) { foreach ($b in @(Value $p 'dstintf')) { $k="$a$([char]31)$b"; if (!$pairs.ContainsKey($k)) {$pairs[$k]=0}; $pairs[$k]++ } } }
    foreach ($k in ($pairs.Keys | Sort-Object)) { $ab=$k.Split([char]31); Edge $g (Node $g $ab[0] $ab[0]) (Node $g $ab[1] $ab[1]) "$($pairs[$k]) allow rules" }
    WriteGraph $g "$prefix-02-policy" 'Configured allow policy relationships' 'Edges count explicit accept policies not explicitly disabled. Any remains literal. Rule order, addresses, schedule, NAT, routing and deny precedence are not evaluated.'
    $g=Graph; foreach ($v in @($vips | Where-Object Scope -eq $scope)) { $id=Node $g "vip/$($v.Name)" "VIP $($v.Name)"; $external=Str $v 'extip'; $internal=Str $v 'mappedip'; Edge $g (Node $g "ext/$external/$(Str $v 'extport')" "External $external : $(Str $v 'extport')") $id (Str $v 'extintf'); Edge $g $id (Node $g "mapped/$internal/$(Str $v 'mappedport')" "Mapped $internal : $(Str $v 'mappedport')") }
    WriteGraph $g "$prefix-03-nat" 'Destination NAT objects' 'Configured VIP definitions only; a VIP does not establish reachability. SNAT and central SNAT are in CSV inventories.'
    $g=Graph; foreach ($r in @($routes | Where-Object Scope -eq $scope)) { if (Has $r 'status' 'disable') { continue }; $dst=Str $r 'dst'; if (!$dst) {$dst='Default/unspecified'}; $dev=Str $r 'device'; $gw=Str $r 'gateway'; $id=Node $g "route/$($r.Name)" "Route $($r.Name) | $dst"; Edge $g $id (Node $g "next/$dev/$gw" "Device $dev | Gateway $gw") }
    WriteGraph $g "$prefix-04-routing" 'Configured IPv4 static routes' 'Not the live routing table. BGP, OSPF, SD-WAN rules and route precedence are not modelled.'
    $g=Graph; foreach ($v in @($p1 | Where-Object Scope -eq $scope)) { $id=Node $g "p1/$($v.Name)" "IPsec $($v.Name)"; $peer=Str $v 'remote-gw'; if (!$peer) {$peer=Str $v 'remotegw-ddns'}; if (!$peer) {$peer='Dynamic / unspecified'}; Edge $g (Node $g "if/$(Str $v 'interface')" "Interface $(Str $v 'interface')") $id; Edge $g $id (Node $g "peer/$peer" $peer) 'configured peer'; foreach ($p in @($p2 | Where-Object { $_.Scope -eq $scope -and (Str $_ 'phase1name') -eq $v.Name })) { Edge $g $id (Node $g "p2/$($p.Name)" "Phase2 $($p.Name) | $(Str $p 'src-subnet') to $(Str $p 'dst-subnet')") } }
    WriteGraph $g "$prefix-05-vpn" 'IPsec tunnel configuration' 'Tunnel configuration and selectors only, not operational tunnel status.'
    $diagramIndex.Add("- $prefix : $(($scope -replace '[\r\n]',' ')) (five diagram pairs in diagrams/)")
}
$counts = @($results | Group-Object Outcome | Sort-Object Name | ForEach-Object { "| $($_.Name) | $($_.Count) |" })
$version = if ($header) { $header -replace '[\r\n]',' ' } else {'No FortiOS version header found.'}
$hash = (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash
@('# FortiGate offline assessment','', '## Source and scope','', "- Version header: $version", "- Source SHA256: $hash", "- Parsed lines: $lineNo", "- Parsed blocks: $($nodes.Count)", "- VDOMs: $($scopes -join ', ')", "- Check definitions: $($catalog.Count)", "- Evaluated result rows: $($results.Count)", '', '## Results','', '| Outcome | Count |','|---|---:|') + $counts + @('', 'Priority is heuristic. FAIL indicates an explicit baseline gap; REVIEW requires validation; NOT ASSESSED is not a pass. No compliance percentage is calculated.', '', '## Diagrams','') + $diagramIndex.ToArray() + @('', '## Limitations','', '- Missing defaults are not assumed secure or insecure. Use a full-config backup for better evidence. Standard omitted policy status is interpreted as enabled; absent action is not treated as accept.', '- Only ordinary IPv4 firewall policies and interface-mode IPsec are evaluated in detail. Policy order is preserved in CSV source-line order; no effective packet simulation is performed.', '- Address and service groups are inventoried, not recursively resolved. No proof of public exposure, rule shadowing, profile efficacy or current vulnerabilities.', '- No live device access. All outputs are sensitive, even though raw passwords, PSKs, private keys and raw commands are not exported.', '', '## Baseline reference','', '- https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/555436/hardening', '- https://docs.fortinet.com/document/fortigate/7.6.0/best-practices/103945/administrative-settings', '- https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/363127/local-in-policy', '- https://docs.fortinet.com/document/fortigate/latest/cli-reference/333889629/config-firewall-policy') | Set-Content -LiteralPath (Join-Path $out 'README.md') -Encoding UTF8
Write-Host "Assessment written to $out"
Write-Host "Checks: $($catalog.Count); result rows: $($results.Count); findings: $(@($results | Where-Object { $_.Outcome -in @('FAIL','REVIEW') }).Count)"
