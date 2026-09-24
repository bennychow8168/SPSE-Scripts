<#
.SYNOPSIS
    Gets the owners of a SharePoint Server Subscription Edition site via REST,
    identifying which of the two farms hosts it, excluding system / farm admin accounts.

.DESCRIPTION
    - Accepts a site, subsite, list, library, folder, form or page URL.
    - Resolves the real web + site collection URL via POST /_api/contextinfo,
      walking up the path until SharePoint answers.
    - Maps the resolved host to a farm using the farm config (wildcards allowed).
    - Returns owners from:
        OwnersGroup          - members of the web's AssociatedOwnerGroup
        SiteCollectionAdmin  - site collection administrators
        FullControl          - (optional) any principal with Full Control on the web
    - Excludes, by default:
        * built-in system principals (SHAREPOINT\system, NT AUTHORITY\*, app@sharepoint)
        * per-farm accounts listed in the farm config "Exclude" (service / setup / farm accounts)
        * members of each farm's "Farm Administrators" group, read live from Central Admin
          via REST when CentralAdminUrl is set (cached per farm per run)
        * anything passed in -ExcludeLogin
    Read-only: only GET requests plus the contextinfo POST (which changes nothing).
    No SharePoint snap-in required; runs from any Windows machine with access to the web apps.

.PARAMETER Url
    Any URL inside the site: site, subsite, list, library, folder, view, page.

.PARAMETER FarmConfigPath
    Optional JSON farm config. Overrides the built-in config. Format:
    {
      "FARM-A": {
        "Hosts": ["sp-a.contoso.local", "*.farma.contoso.local"],
        "CentralAdminUrl": "https://ca-a.contoso.local:9999",
        "Exclude": ["CONTOSO\\sp-farm-a", "CONTOSO\\sp-setup*"]
      },
      "FARM-B": { "Hosts": ["sp-b.contoso.local"], "CentralAdminUrl": "", "Exclude": [] }
    }
    The older format { "FARM-A": ["host1","host2"] } is still accepted (hosts only).

.PARAMETER ExcludeLogin
    Extra login patterns to exclude (wildcards OK). Matched against both the claims
    login (i:0#.w|contoso\user) and the plain login (contoso\user).

.PARAMETER IncludeSystemAccounts
    Escape hatch: disable all exclusions and return every owner.

.PARAMETER Scope
    Web | SiteCollection | Both (default Both).

.PARAMETER IncludeFullControl
    Also report every principal holding Full Control on the web (SP groups expanded).

.PARAMETER Credential
    Optional. Defaults to the current Windows identity (UseDefaultCredentials).

.PARAMETER MailTo
    One or more recipients. When set, an HTML report is emailed after all URLs are processed.
    One table per site; one row per user with Name, Login ID, Email and Access
    (SharePoint group name, Site Collection Administrator, or Direct: Full Control).

.PARAMETER MailCc
    Optional CC recipients.

.PARAMETER MailFrom
    Sender address. Required with -MailTo.

.PARAMETER SmtpServer
    SMTP server / relay. Required with -MailTo.

.PARAMETER SmtpPort
    Default 25.

.PARAMETER SmtpUseSsl
    Use STARTTLS / SSL to the SMTP server.

.PARAMETER SmtpCredential
    SMTP auth credential. Omit for anonymous relay.

.PARAMETER SmtpUseDefaultCredentials
    Authenticate to SMTP as the current Windows identity (e.g. Exchange integrated auth).

.PARAMETER Subject
    Optional subject. Default: "SharePoint site owners report - <date>".

.PARAMETER HtmlReportPath
    Optional path to also save the HTML report (handy for previewing before emailing).

.EXAMPLE
    .\Get-SPSiteOwners.ps1 -Url "https://sp-a.contoso.local/sites/HR/Shared Documents/Forms/AllItems.aspx"

.EXAMPLE
    Get-Content urls.txt | .\Get-SPSiteOwners.ps1 -FarmConfigPath .\farms.json -ExcludeLogin 'CONTOSO\svc-*' |
        Export-Csv .\owners.csv -NoTypeInformation

.EXAMPLE
    Get-Content urls.txt | .\Get-SPSiteOwners.ps1 -MailTo 'sp-team@contoso.com','benny@contoso.com' `
        -MailFrom 'sharepoint-report@contoso.com' -SmtpServer 'smtp.contoso.local' `
        -HtmlReportPath .\owners.html | Out-Null
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, ValueFromPipeline)]
    [string[]]$Url,

    [string]$FarmConfigPath,

    [string[]]$ExcludeLogin,

    [switch]$IncludeSystemAccounts,

    [ValidateSet('Web', 'SiteCollection', 'Both')]
    [string]$Scope = 'Both',

    [switch]$IncludeFullControl,

    [pscredential]$Credential,

    # ---- Email ----
    [string[]]$MailTo,
    [string[]]$MailCc,
    [string]$MailFrom,
    [string]$SmtpServer,
    [int]$SmtpPort = 25,
    [switch]$SmtpUseSsl,
    [pscredential]$SmtpCredential,
    [switch]$SmtpUseDefaultCredentials,
    [string]$Subject,
    [string]$HtmlReportPath
)

begin {
    #region ---- Farm config (edit to match your AAMs / HNSC hosts / service accounts) ----
    $FarmConfig = [ordered]@{
        'FARM-A' = @{
            Hosts           = @('sp-a.contoso.local', 'mysite-a.contoso.local', '*.farma.contoso.local')
            CentralAdminUrl = 'https://ca-a.contoso.local:9999'
            Exclude         = @('CONTOSO\sp-farm-a', 'CONTOSO\sp-setup')
        }
        'FARM-B' = @{
            Hosts           = @('sp-b.contoso.local', 'mysite-b.contoso.local', '*.farmb.contoso.local')
            CentralAdminUrl = 'https://ca-b.contoso.local:9999'
            Exclude         = @('CONTOSO\sp-farm-b', 'CONTOSO\sp-setup')
        }
    }
    if ($FarmConfigPath) {
        $json = Get-Content -Path $FarmConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json
        $FarmConfig = [ordered]@{}
        foreach ($p in $json.PSObject.Properties) {
            if ($p.Value -is [array] -or $p.Value -is [string]) {
                $FarmConfig[$p.Name] = @{ Hosts = @($p.Value); CentralAdminUrl = $null; Exclude = @() }
            }
            else {
                $FarmConfig[$p.Name] = @{
                    Hosts           = @($p.Value.Hosts)
                    CentralAdminUrl = $p.Value.CentralAdminUrl
                    Exclude         = @($p.Value.Exclude | Where-Object { $_ })
                }
            }
        }
    }

    # Always-excluded system principals (plain or claims form)
    $BuiltInExclude = @(
        'SHAREPOINT\system'
        'NT AUTHORITY\*'
        '*app@sharepoint'
    )
    #endregion

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $PrincipalTypes  = @{ 1 = 'User'; 2 = 'DistributionList'; 4 = 'SecurityGroup'; 8 = 'SharePointGroup' }
    $UserSelect      = '$select=Id,Title,Email,LoginName,PrincipalType'
    $FarmAdminCache  = @{}

    # Collected for the HTML report / email
    $AllResults = [System.Collections.Generic.List[object]]::new()
    $Failures   = [System.Collections.Generic.List[object]]::new()

    if ($MailTo -and (-not $MailFrom -or -not $SmtpServer)) {
        throw '-MailFrom and -SmtpServer are required when -MailTo is specified.'
    }

    function ConvertTo-HtmlText { param($Value) [System.Net.WebUtility]::HtmlEncode([string]$Value) }

    function Get-AccessLabel {
        param($Row)
        switch ($Row.Source) {
            'OwnersGroup'         { "SharePoint group: $($Row.ViaGroup)" }
            'SiteCollectionAdmin' { 'Site Collection Administrator' }
            'FullControl'         {
                if ($Row.ViaGroup) { "SharePoint group: $($Row.ViaGroup) (Full Control)" }
                else               { 'Direct: Full Control' }
            }
        }
    }

    function Merge-OwnerRows {
        # One row per user per site; access sources combined
        param($Rows)
        foreach ($g in ($Rows | Group-Object LoginName)) {
            $first  = $g.Group[0]
            $labels = @($g.Group | ForEach-Object { Get-AccessLabel $_ } | Select-Object -Unique)
            # "Group X (Full Control)" is redundant when "Group X" is already listed
            $labels = @($labels | Where-Object {
                    -not ($_ -match '^(SharePoint group: .+) \(Full Control\)$' -and $labels -contains $Matches[1]) })
            $name = $first.DisplayName
            if ($first.PrincipalType -eq 'SecurityGroup') { $name = "$name (AD group)" }
            [pscustomobject]@{
                Name    = $name
                LoginId = ($first.LoginName -split '\|')[-1]
                Email   = $first.Email
                Access  = $labels
            }
        }
    }

    function New-OwnerReportHtml {
        param($Results, $Failures)
        $th = 'style="background:#0f5e9c;color:#ffffff;text-align:left;padding:6px 10px;border:1px solid #0f5e9c;"'
        $td = 'style="padding:6px 10px;border:1px solid #d0d7de;vertical-align:top;"'
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"></head>')
        [void]$sb.Append('<body style="font-family:Segoe UI,Microsoft JhengHei,Arial,sans-serif;font-size:13px;color:#1f2328;">')
        [void]$sb.Append("<h2 style=`"margin:0 0 4px 0;`">SharePoint site owners report</h2>")
        [void]$sb.Append("<p style=`"margin:0 0 16px 0;color:#57606a;`">Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') on $(ConvertTo-HtmlText $env:COMPUTERNAME) &middot; $($Results.Count) site(s)</p>")

        foreach ($r in $Results) {
            $c = $r.Context
            $perm = if ($c.UniquePerms) { 'Unique' } else { 'Inherited from parent' }
            [void]$sb.Append('<div style="margin:0 0 24px 0;">')
            [void]$sb.Append("<h3 style=`"margin:0 0 4px 0;`"><a href=`"$(ConvertTo-HtmlText $c.WebUrl)`">$(ConvertTo-HtmlText $c.WebUrl)</a></h3>")
            [void]$sb.Append('<p style="margin:0 0 8px 0;color:#57606a;">')
            [void]$sb.Append("Farm: <b>$(ConvertTo-HtmlText $c.Farm)</b> &middot; Site collection: $(ConvertTo-HtmlText $c.SiteUrl) &middot; Permissions: $perm")
            if ($c.InputUrl.TrimEnd('/') -ne $c.WebUrl) { [void]$sb.Append("<br>Requested URL: $(ConvertTo-HtmlText $c.InputUrl)") }
            [void]$sb.Append('</p>')

            $users = @(Merge-OwnerRows $r.Rows | Sort-Object Name)
            if (-not $users) {
                [void]$sb.Append('<p style="color:#9a6700;"><i>No owners found after excluding system / farm admin accounts.</i></p></div>')
                continue
            }
            [void]$sb.Append('<table style="border-collapse:collapse;min-width:600px;">')
            [void]$sb.Append("<tr><th $th>Name</th><th $th>Login ID</th><th $th>Email</th><th $th>SharePoint group / Direct access</th></tr>")
            $i = 0
            foreach ($u in $users) {
                $bg = if ($i++ % 2) { ' bgcolor="#f6f8fa"' } else { '' }
                $access = ($u.Access | ForEach-Object { ConvertTo-HtmlText $_ }) -join '<br>'
                $email  = if ($u.Email) { "<a href=`"mailto:$(ConvertTo-HtmlText $u.Email)`">$(ConvertTo-HtmlText $u.Email)</a>" } else { '&mdash;' }
                [void]$sb.Append("<tr$bg><td $td>$(ConvertTo-HtmlText $u.Name)</td><td $td>$(ConvertTo-HtmlText $u.LoginId)</td><td $td>$email</td><td $td>$access</td></tr>")
            }
            [void]$sb.Append('</table></div>')
        }

        if ($Failures.Count) {
            [void]$sb.Append('<h3 style="color:#cf222e;margin:0 0 4px 0;">Failed URLs</h3><table style="border-collapse:collapse;">')
            [void]$sb.Append("<tr><th $th>URL</th><th $th>Error</th></tr>")
            foreach ($f in $Failures) {
                [void]$sb.Append("<tr><td $td>$(ConvertTo-HtmlText $f.Url)</td><td $td>$(ConvertTo-HtmlText $f.Error)</td></tr>")
            }
            [void]$sb.Append('</table>')
        }
        [void]$sb.Append('</body></html>')
        $sb.ToString()
    }

    function Send-OwnerReport {
        param([string]$Html)
        $msg  = [System.Net.Mail.MailMessage]::new()
        $smtp = [System.Net.Mail.SmtpClient]::new($SmtpServer, $SmtpPort)
        try {
            $msg.From = $MailFrom
            foreach ($a in $MailTo) { $msg.To.Add($a) }
            foreach ($a in $MailCc) { if ($a) { $msg.CC.Add($a) } }
            $msg.Subject         = if ($Subject) { $Subject } else { "SharePoint site owners report - $(Get-Date -Format 'yyyy-MM-dd')" }
            $msg.SubjectEncoding = [System.Text.Encoding]::UTF8
            $msg.Body            = $Html
            $msg.BodyEncoding    = [System.Text.Encoding]::UTF8
            $msg.IsBodyHtml      = $true

            $smtp.EnableSsl = [bool]$SmtpUseSsl
            if ($SmtpCredential)                { $smtp.Credentials = $SmtpCredential.GetNetworkCredential() }
            elseif ($SmtpUseDefaultCredentials) { $smtp.UseDefaultCredentials = $true }

            $smtp.Send($msg)
            Write-Host "Report emailed to $($MailTo -join ', ')" -ForegroundColor Green
        }
        finally {
            $msg.Dispose()
            $smtp.Dispose()
        }
    }

    function Invoke-SPRest {
        param(
            [Parameter(Mandatory)][string]$Uri,
            [ValidateSet('GET', 'POST')][string]$Method = 'GET'
        )
        $p = @{
            Uri         = $Uri
            Method      = $Method
            Headers     = @{ Accept = 'application/json;odata=nometadata' }
            ErrorAction = 'Stop'
        }
        if ($Method -eq 'POST') {
            $p.ContentType = 'application/json;odata=nometadata'
            $p.Body        = ''
        }
        if ($Credential) { $p.Credential = $Credential } else { $p.UseDefaultCredentials = $true }
        Invoke-RestMethod @p
    }

    function Get-FarmForHost {
        param([string]$HostName)
        $hits = foreach ($farm in $FarmConfig.Keys) {
            foreach ($pattern in $FarmConfig[$farm].Hosts) {
                if ($HostName -like $pattern) { $farm; break }
            }
        }
        $hits = @($hits | Select-Object -Unique)
        switch ($hits.Count) {
            0       { Write-Warning "Host '$HostName' is not in the farm config."; 'Unmapped' }
            1       { $hits[0] }
            default { Write-Warning "Host '$HostName' matches multiple farms: $($hits -join ', ')"; 'Ambiguous' }
        }
    }

    function Get-FarmAdminLogins {
        # Reads the Farm Administrators group from Central Admin via REST; cached per farm.
        param([string]$Farm)
        if ($FarmAdminCache.ContainsKey($Farm)) { return $FarmAdminCache[$Farm] }

        $logins = @()
        $ca = if ($FarmConfig.Contains($Farm)) { $FarmConfig[$Farm].CentralAdminUrl } else { $null }
        if ($ca) {
            $ca = $ca.TrimEnd('/')
            foreach ($path in "/_api/web/sitegroups/getbyname('Farm%20Administrators')/users?`$select=LoginName",
                              "/_api/web/AssociatedOwnerGroup/users?`$select=LoginName") {
                try {
                    $r = Invoke-SPRest -Uri "$ca$path"
                    $logins = @($r.value.LoginName | Where-Object { $_ })
                    Write-Verbose "[$Farm] $($logins.Count) Farm Administrators read from $ca"
                    break
                }
                catch { Write-Verbose "[$Farm] Farm Administrators lookup failed at $ca$path : $($_.Exception.Message)" }
            }
            if (-not $logins) {
                Write-Warning "[$Farm] Could not read Farm Administrators from $ca - falling back to the static Exclude list only."
            }
        }
        $FarmAdminCache[$Farm] = $logins
        $logins
    }

    function Get-ExclusionPatterns {
        param([string]$Farm)
        if ($IncludeSystemAccounts) { return @() }
        $list = @($BuiltInExclude) + @($ExcludeLogin | Where-Object { $_ })
        if ($FarmConfig.Contains($Farm)) {
            $list += @($FarmConfig[$Farm].Exclude)
            $list += @(Get-FarmAdminLogins -Farm $Farm)
        }
        @($list | Where-Object { $_ } | Select-Object -Unique)
    }

    function Test-Excluded {
        param($Principal, [string[]]$Patterns)
        if (-not $Patterns) { return $false }
        $raw   = [string]$Principal.LoginName
        $plain = ($raw -split '\|')[-1]          # i:0#.w|contoso\user -> contoso\user
        foreach ($pat in $Patterns) {
            $plainPat = ($pat -split '\|')[-1]
            if ($raw -like $pat -or $plain -like $pat -or $plain -like $plainPat) { return $true }
        }
        $false
    }

    function New-OwnerRow {
        param($Context, [string]$Source, [string]$ViaGroup, $Principal)
        if (Test-Excluded -Principal $Principal -Patterns $Context.Exclusions) {
            Write-Verbose "Excluded: $($Principal.LoginName) ($Source)"
            return
        }
        [pscustomobject]@{
            Farm               = $Context.Farm
            InputUrl           = $Context.InputUrl
            SiteCollectionUrl  = $Context.SiteUrl
            WebUrl             = $Context.WebUrl
            WebUniquePerms     = $Context.UniquePerms
            Source             = $Source
            ViaGroup           = $ViaGroup
            DisplayName        = $Principal.Title
            LoginName          = $Principal.LoginName
            Email              = $Principal.Email
            PrincipalType      = $PrincipalTypes[[int]$Principal.PrincipalType]
        }
    }

    function Resolve-SPWebFromUrl {
        param([Parameter(Mandatory)][string]$InputUrl)

        if ($InputUrl -notmatch '^https?://') { throw "URL must start with http:// or https:// : $InputUrl" }
        $uri  = [Uri]$InputUrl
        $root = $uri.GetLeftPart([UriPartial]::Authority)

        $segments = @([Uri]::UnescapeDataString($uri.AbsolutePath).Trim('/') -split '/' | Where-Object { $_ })

        $cut = -1
        for ($i = 0; $i -lt $segments.Count; $i++) {
            if ($segments[$i] -in '_layouts', '_vti_bin', '_api', 'Forms') { $cut = $i; break }
        }
        if ($cut -ge 0) { $segments = if ($cut -gt 0) { $segments[0..($cut - 1)] } else { @() } }

        while ($segments.Count -gt 0 -and $segments[-1] -match '\.[A-Za-z0-9]{2,5}$') {
            $segments = if ($segments.Count -gt 1) { $segments[0..($segments.Count - 2)] } else { @() }
        }

        for ($n = $segments.Count; $n -ge 0; $n--) {
            $path = if ($n -gt 0) {
                '/' + (($segments[0..($n - 1)] | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
            } else { '' }
            $candidate = "$root$path"
            try {
                $ctx = Invoke-SPRest -Uri "$candidate/_api/contextinfo" -Method POST
                if ($ctx.WebFullUrl) {
                    Write-Verbose "Resolved via $candidate"
                    return [pscustomobject]@{
                        WebUrl         = $ctx.WebFullUrl.TrimEnd('/')
                        SiteUrl        = $ctx.SiteFullUrl.TrimEnd('/')
                        LibraryVersion = $ctx.LibraryVersion
                    }
                }
            }
            catch {
                $code = $_.Exception.Response.StatusCode.value__
                if ($code -in 401, 403) { throw "Access denied ($code) at $candidate - check the account's permissions." }
                Write-Verbose "No web at $candidate ($code)"
            }
        }
        throw "Could not resolve a SharePoint web from: $InputUrl"
    }
}

process {
    foreach ($u in $Url) {
        try {
            $resolved = Resolve-SPWebFromUrl -InputUrl $u
            $farm     = Get-FarmForHost -HostName ([Uri]$resolved.WebUrl).Host
            $web      = Invoke-SPRest -Uri "$($resolved.WebUrl)/_api/web?`$select=Title,HasUniqueRoleAssignments"

            $ctx = [pscustomobject]@{
                Farm        = $farm
                InputUrl    = $u
                SiteUrl     = $resolved.SiteUrl
                WebUrl      = $resolved.WebUrl
                UniquePerms = [bool]$web.HasUniqueRoleAssignments
                Exclusions  = Get-ExclusionPatterns -Farm $farm
            }
            Write-Verbose "Farm=$farm Site=$($ctx.SiteUrl) Web=$($ctx.WebUrl) Build=$($resolved.LibraryVersion) ExclusionPatterns=$($ctx.Exclusions.Count)"

            $rows = [System.Collections.Generic.List[object]]::new()

            # --- Owners group of the web ---
            if ($Scope -in 'Web', 'Both') {
                $grp = $null
                try { $grp = Invoke-SPRest -Uri "$($ctx.WebUrl)/_api/web/AssociatedOwnerGroup?`$select=Id,Title" } catch { }
                if ($grp -and $grp.Id -and -not $grp.'odata.null') {
                    $members = Invoke-SPRest -Uri "$($ctx.WebUrl)/_api/web/sitegroups/getbyid($($grp.Id))/users?$UserSelect"
                    foreach ($m in $members.value) { $r = New-OwnerRow $ctx 'OwnersGroup' $grp.Title $m; if ($r) { $rows.Add($r) } }
                }
                else { Write-Warning "No associated owners group on $($ctx.WebUrl)." }
            }

            # --- Site collection administrators ---
            if ($Scope -in 'SiteCollection', 'Both') {
                $admins = Invoke-SPRest -Uri "$($ctx.SiteUrl)/_api/web/siteusers?`$filter=IsSiteAdmin%20eq%20true&$UserSelect"
                foreach ($a in $admins.value) { $r = New-OwnerRow $ctx 'SiteCollectionAdmin' $null $a; if ($r) { $rows.Add($r) } }
            }

            # --- Anyone with Full Control on the web (optional) ---
            if ($IncludeFullControl) {
                $ras = Invoke-SPRest -Uri "$($ctx.WebUrl)/_api/web/roleassignments?`$expand=Member,RoleDefinitionBindings"
                foreach ($ra in $ras.value) {
                    $isFull = @($ra.RoleDefinitionBindings | Where-Object { $_.RoleTypeKind -eq 5 }).Count -gt 0
                    if (-not $isFull) { continue }
                    if ($ra.Member.PrincipalType -eq 8) {
                        $gm = Invoke-SPRest -Uri "$($ctx.WebUrl)/_api/web/sitegroups/getbyid($($ra.Member.Id))/users?$UserSelect"
                        foreach ($m in $gm.value) { $r = New-OwnerRow $ctx 'FullControl' $ra.Member.Title $m; if ($r) { $rows.Add($r) } }
                    }
                    else { $r = New-OwnerRow $ctx 'FullControl' $null $ra.Member; if ($r) { $rows.Add($r) } }
                }
            }

            if ($rows.Count -eq 0) {
                Write-Warning "No business owners left for $($ctx.WebUrl) after exclusions (run with -IncludeSystemAccounts to see all)."
            }
            $AllResults.Add([pscustomobject]@{ Context = $ctx; Rows = @($rows) })
            $rows
        }
        catch {
            Write-Error "[$u] $($_.Exception.Message)"
            $Failures.Add([pscustomobject]@{ Url = $u; Error = $_.Exception.Message })
        }
    }
}

end {
    if (-not $MailTo -and -not $HtmlReportPath) { return }

    $html = New-OwnerReportHtml -Results $AllResults -Failures $Failures

    if ($HtmlReportPath) {
        $outPath = if ([System.IO.Path]::IsPathRooted($HtmlReportPath)) { $HtmlReportPath }
                   else { Join-Path (Get-Location).Path $HtmlReportPath }
        [System.IO.File]::WriteAllText($outPath, $html, [System.Text.UTF8Encoding]::new($true))
        Write-Host "HTML report saved to $outPath" -ForegroundColor Green
    }

    if ($MailTo) {
        try { Send-OwnerReport -Html $html }
        catch { Write-Error "Failed to send email: $($_.Exception.Message)" }
    }
}
