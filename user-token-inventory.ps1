<#
.SYNOPSIS
Lists all HCP Terraform user tokens for the user who owns TFE_TOKEN, highlighting those created before a cutoff date.

.DESCRIPTION
Reads the user token from the TFE_TOKEN environment variable and lists token metadata (never secret values).
Tokens created before 00:00 local time on the cutoff date are marked with * and highlighted.

.PARAMETER CutoffDate
Cutoff date (YYYY-MM-DD). Defaults to the CUTOFF_DATE environment variable, or the constant default below.

.PARAMETER Sort
Sort by 'expiry' (default; expired tokens first, tokens without an expiry last) or 'created'.

.PARAMETER OutputFile
Also write the report (user details, hashes, tokens) to this file as JSON. An existing file is overwritten.

.PARAMETER Json
Print the JSON report to the pipeline instead of a table.

.EXAMPLE
$secure = Read-Host 'HCP Terraform user token' -AsSecureString
$env:TFE_TOKEN = [Net.NetworkCredential]::new('', $secure).Password
./user-token-inventory.ps1 -OutputFile tokens.json
#>
[CmdletBinding()]
param(
    # Single report date (YYYY-MM-DD) used everywhere unless overridden.
    [string]$CutoffDate = $(if ($env:CUTOFF_DATE) { $env:CUTOFF_DATE } else { '2026-12-15' }),
    [ValidateSet('created', 'expiry')]
    [string]$Sort = 'expiry',
    [string]$OutputFile,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'

function ConvertTo-Utc([object]$Value) {
    if ($Value -is [DateTime]) { return ([DateTimeOffset]$Value.ToUniversalTime()) }
    if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime() }
    if ($Value -isnot [string] -or $Value -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$') {
        throw 'Invalid token timestamp.'
    }
    return [DateTimeOffset]::Parse($Value, [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime()
}

function Format-Utc([object]$Value) {
    if ($null -eq $Value) { return $null }
    return ([DateTimeOffset]$Value).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Invoke-Api([string]$Uri) {
    $response = Invoke-WebRequest -Uri $Uri -Method Get -UseBasicParsing -Headers @{
        Authorization = "Bearer $env:TFE_TOKEN"
        Accept        = 'application/vnd.api+json'
    }
    $content = $response.Content
    if ($content -is [byte[]]) { $content = [Text.Encoding]::UTF8.GetString($content) }
    # Trailing newlines are ignored so the hash matches the Bash script's.
    $text = ([string]$content).TrimEnd("`r", "`n")
    [pscustomobject]@{ Text = $text; Data = (ConvertFrom-Json -InputObject $text) }
}

function Get-Sha256([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-Property([object]$Object, [string]$Name) {
    if ($null -eq $Object -or $null -eq $Object.PSObject.Properties[$Name]) { return $null }
    return , $Object.PSObject.Properties[$Name].Value
}

try {
    if ([string]::IsNullOrEmpty($env:TFE_TOKEN)) {
        throw 'set TFE_TOKEN to an HCP Terraform user token.'
    }
    if ($env:TFE_TOKEN -match '[\s\p{Cc}]') {
        throw 'TFE_TOKEN must not contain whitespace or control characters.'
    }
    if ($OutputFile -and (Test-Path -LiteralPath $OutputFile -PathType Container)) {
        throw '-OutputFile path is a directory.'
    }

    $cutoffLocal = [DateTime]::MinValue
    if (-not [DateTime]::TryParseExact($CutoffDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$cutoffLocal)) {
        throw 'CutoffDate must be a valid date in YYYY-MM-DD format.'
    }
    # An unspecified-kind date is interpreted in the local time zone.
    $cutoff = ([DateTimeOffset]$cutoffLocal).ToUniversalTime()

    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    $account = (Invoke-Api 'https://app.terraform.io/api/v2/account/details').Data
    $user = Get-Property $account 'data'
    $authResource = Get-Property (Get-Property (Get-Property $user 'relationships') 'authenticated-resource') 'data'
    if ((Get-Property $user 'type') -ne 'users' -or
        [string](Get-Property $user 'id') -notmatch '^user-[A-Za-z0-9]+$' -or
        (Get-Property $authResource 'type') -ne 'users' -or
        (Get-Property $authResource 'id') -ne (Get-Property $user 'id')) {
        throw 'Expected an authenticated user account; use a user token, not a team or organization token.'
    }
    $userAttributes = Get-Property $user 'attributes'
    $userInfo = [ordered]@{
        'id'                 = $user.id
        'username'           = Get-Property $userAttributes 'username'
        'email'              = Get-Property $userAttributes 'email'
        'auth-method'        = Get-Property $userAttributes 'auth-method'
        'is-sso-login'       = Get-Property $userAttributes 'is-sso-login'
        'is-service-account' = Get-Property $userAttributes 'is-service-account'
    }

    $apiResponse = Invoke-Api "https://app.terraform.io/api/v2/users/$($user.id)/authentication-tokens"
    $data = Get-Property $apiResponse.Data 'data'
    if ($data -isnot [array]) {
        throw 'Invalid token inventory response: data is not an array.'
    }

    $now = [DateTimeOffset]::UtcNow
    $tokens = foreach ($item in @($data)) {
        $attributes = Get-Property $item 'attributes'
        if ($null -eq $attributes -or $null -eq $attributes.PSObject.Properties['created-at'] -or
            $null -eq $attributes.PSObject.Properties['expired-at']) {
            throw 'Invalid token inventory response: missing token timestamps.'
        }
        $created = ConvertTo-Utc $attributes.'created-at'
        $expires = if ($null -eq $attributes.'expired-at') { $null } else { ConvertTo-Utc $attributes.'expired-at' }
        $lastUsed = if ($null -eq $attributes.'last-used-at') { $null } else { ConvertTo-Utc $attributes.'last-used-at' }
        $createdBy = Get-Property (Get-Property (Get-Property (Get-Property $item 'relationships') 'created-by') 'data') 'id'
        [pscustomobject]@{
            Created = $created
            Expires = if ($null -eq $expires) { [DateTimeOffset]::MaxValue } else { $expires }
            Row     = [ordered]@{
                'id'            = $item.id
                'description'   = $attributes.description
                'created-at'    = Format-Utc $created
                'last-used-at'  = Format-Utc $lastUsed
                'expired-at'    = Format-Utc $expires
                'created-by'    = $createdBy
                'before-cutoff' = ($created -lt $cutoff)
                'status'        = if ($null -ne $expires -and $expires -le $now) { 'expired' } else { 'active' }
            }
        }
    }

    $keys = if ($Sort -eq 'expiry') { 'Expires', 'Created' } else { 'Created' }
    $report = @(@($tokens) | Where-Object { $_ } | Sort-Object -Property $keys | ForEach-Object { [pscustomobject]$_.Row })

    $before = @($report | Where-Object { $_.'before-cutoff' }).Count
    $offset = ([DateTimeOffset]$cutoffLocal).Offset
    $offsetText = '{0}{1:hhmm}' -f $(if ($offset -lt [TimeSpan]::Zero) { '-' } else { '+' }), $offset
    $document = [ordered]@{
        'report' = [ordered]@{
            'user'                 = $userInfo
            'generated-at'         = (Format-Utc ([DateTimeOffset]::UtcNow)) -replace '\.\d{3}Z$', 'Z'
            'generated-on-host'    = [Environment]::MachineName
            'generated-by-os-user' = [Environment]::UserName
            'api-url'              = 'https://app.terraform.io/api/v2'
            'cutoff-date'          = $CutoffDate
            'cutoff-utc'           = (Format-Utc $cutoff) -replace '\.\d{3}Z$', 'Z'
            'local-time-zone'      = "$([TimeZoneInfo]::Local.Id) $offsetText"
            'sort'                 = $Sort
            'script'               = Split-Path -Leaf $PSCommandPath
            'script-sha256'        = (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLowerInvariant()
            'api-response-sha256'  = Get-Sha256 $apiResponse.Text
            'total-tokens'         = $report.Count
            'tokens-before-cutoff' = $before
        }
        'tokens' = $report
    }
    $jsonText = ConvertTo-Json -InputObject $document -Depth 6

    if ($OutputFile) {
        $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
        [IO.File]::WriteAllText($path, '')
        if ($IsLinux -or $IsMacOS) {
            [IO.File]::SetUnixFileMode($path, [IO.UnixFileMode]'UserRead, UserWrite')
        }
        [IO.File]::WriteAllText($path, $jsonText + [Environment]::NewLine, (New-Object Text.UTF8Encoding($false)))
        [Console]::Error.WriteLine("Wrote $($report.Count) tokens to $OutputFile")
    }

    if ($Json) {
        Write-Output $jsonText
        exit 0
    }

    $clean = {
        param($Value)
        if ($Value -is [bool]) { return "$Value".ToLowerInvariant() }
        if ($null -eq $Value -or "$Value" -eq '') { return '-' }
        return ("$Value" -replace '[\p{Cc}]', ' ')
    }
    $headers = 'ID', 'DESCRIPTION', 'CREATED', 'LAST USED', 'EXPIRES', 'STATUS', 'FLAG'
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($token in $report) {
        $rows.Add(@(
            (& $clean $token.id), (& $clean $token.description), (& $clean $token.'created-at'),
            (& $clean $token.'last-used-at'), (& $clean $token.'expired-at'), (& $clean $token.status),
            $(if ($token.'before-cutoff') { "BEFORE $CutoffDate" } else { '-' })
        ))
    }

    $widths = 0..($headers.Count - 1) | ForEach-Object {
        $column = $_
        (@($headers[$column]) + @($rows | ForEach-Object { $_[$column] }) | Measure-Object -Property Length -Maximum).Maximum
    }
    $formatRow = {
        param($Cells)
        (0..($Cells.Count - 1) | ForEach-Object { ([string]$Cells[$_]).PadRight($widths[$_]) }) -join '  '
    }

    $color = -not [Console]::IsOutputRedirected -and -not $env:NO_COLOR
    $info = $document.report
    $lines = @()
    $lines += @{ Text = 'HCP Terraform user token report'; Highlight = $false }
    $lines += @{ Text = "User:                 $(& $clean $info.user.username) <$(& $clean $info.user.email)>"; Highlight = $false }
    $lines += @{ Text = "User ID:              $(& $clean $info.user.id) (auth method: $(& $clean $info.user.'auth-method'), SSO login: $(& $clean $info.user.'is-sso-login'))"; Highlight = $false }
    $lines += @{ Text = "Generated (UTC):      $($info.'generated-at') on $(& $clean $info.'generated-on-host') by $(& $clean $info.'generated-by-os-user')"; Highlight = $false }
    $lines += @{ Text = "Cutoff:               $CutoffDate 00:00 $(& $clean $info.'local-time-zone') = $($info.'cutoff-utc')"; Highlight = $false }
    $lines += @{ Text = "Script SHA-256:       $($info.'script-sha256')"; Highlight = $false }
    $lines += @{ Text = "API response SHA-256: $($info.'api-response-sha256')"; Highlight = $false }
    $lines += @{ Text = ''; Highlight = $false }
    $lines += @{ Text = "$($report.Count) tokens total, $before created before $CutoffDate (marked with * and highlighted)"; Highlight = $false }
    $lines += @{ Text = ''; Highlight = $false }
    if ($report.Count -gt 0) {
        $lines += @{ Text = '  ' + (& $formatRow $headers).TrimEnd(); Highlight = $false }
        for ($i = 0; $i -lt $rows.Count; $i++) {
            $marker = if ($report[$i].'before-cutoff') { '* ' } else { '  ' }
            $lines += @{ Text = $marker + (& $formatRow $rows[$i]).TrimEnd(); Highlight = [bool]$report[$i].'before-cutoff' }
        }
    }
    foreach ($line in $lines) {
        if ($color -and $line.Highlight) { Write-Host $line.Text -ForegroundColor Yellow }
        else { Write-Output $line.Text }
    }
}
catch {
    [Console]::Error.WriteLine("Error: $($_.Exception.Message)")
    exit 1
}
