# Tier 2 checks for Install-PassBundle.ps1. Run as admin on a disposable
# Windows machine (CI runner or VM): it writes and removes machine policies.
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script = Join-Path $PSScriptRoot "..\Install-PassBundle.ps1"
$chromeRoot = "HKLM:\SOFTWARE\Policies\Google\Chrome"
$edgeRoot = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
$firefoxRoot = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
$ownPolicies = "HKLM:\SOFTWARE\PassBundle\BrowserPolicies"
# PassBundle's own extension ID, which a build loaded by hand has (DESIGN.md,
# "PassBundle's extension IDs"): it gets the extension's settings and may
# reach the agent, and nothing force-installs it.
$ownId = "cenoidjoogmoieibpcokkafjnaabhokg"
$failures = 0

function Check([string] $Name, [scriptblock] $Condition) {
  if (& $Condition) { Write-Output "ok    $Name" }
  else { Write-Output "FAIL  $Name"; $script:failures++ }
}
function Forcelist([string] $Root) {
  $path = Join-Path $Root "ExtensionInstallForcelist"
  if (-not (Test-Path $path)) { return @() }
  $item = Get-Item $path
  @($item.GetValueNames() | ForEach-Object { [string] $item.GetValue($_) })
}
function Dword([string] $Root, [string] $Name) {
  if (-not (Test-Path $Root)) { return $null }
  (Get-Item $Root).GetValue($Name)
}
# A registry value ("" names the key's default), or $null where it isn't there.
function RegValue([string] $Path, [string] $Name) {
  if (-not (Test-Path $Path)) { return $null }
  (Get-Item $Path).GetValue($Name)
}
# The extensions a browser has managed settings for, by ID.
function ManagedIds([string] $Root) {
  $path = "$Root\3rdparty\extensions"
  if (-not (Test-Path $path)) { return @() }
  @(Get-ChildItem $path | ForEach-Object { $_.PSChildName })
}
# The ExtensionSettings policy's JSON string (DESIGN.md, "Pinned to the
# toolbar"), read as JSON, or $null where there's none.
function SettingsString([string] $Root) {
  $value = RegValue $Root "ExtensionSettings"
  if ($null -eq $value) { return $null }
  ConvertFrom-Json -InputObject ([string] $value)
}
# One extension's entry in that string, as compact JSON, or $null.
function SettingsEntry([string] $Root, [string] $Id) {
  $settings = SettingsString $Root
  if ($null -eq $settings -or -not $settings.PSObject.Properties[$Id]) { return $null }
  ConvertTo-Json -InputObject $settings.PSObject.Properties[$Id].Value -Compress -Depth 10
}
# The IDs that string has entries for.
function SettingsIds([string] $Root) {
  $settings = SettingsString $Root
  if ($null -eq $settings) { return @() }
  @($settings.PSObject.Properties | ForEach-Object { $_.Name })
}
function SameSet($A, $B) { -not (Compare-Object @($A) @($B)) }
# What a run says, its warnings included, as text.
function Said([scriptblock] $Run) {
  @(& $Run 3>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.WarningRecord]) { $_.Message } else { "$_" } })
}
# Our pins: Chrome's toolbar_pin and Edge's toolbar_state, and nothing else in the entry.
$chromePin = '{"toolbar_pin":"force_pinned"}'
$edgePin = '{"toolbar_state":"force_shown"}'

# Another vendor already force-installs an extension. We must not touch it.
$foreign = "cccccccccccccccccccccccccccccccc;https://clients2.google.com/service/update2/crx"
New-Item -Path "$chromeRoot\ExtensionInstallForcelist" -Force | Out-Null
New-ItemProperty -Path "$chromeRoot\ExtensionInstallForcelist" -Name "1" -Value $foreign -PropertyType String -Force | Out-Null
# And has extension settings of its own, as group policy writes them: a JSON
# string. Our pins are added to it, and nothing of theirs changes.
$foreignSettings = '{"*":{"blocked_permissions":["usb"]},"cccccccccccccccccccccccccccccccc":{"installation_mode":"blocked"}}'
New-ItemProperty -Path $chromeRoot -Name "ExtensionSettings" -Value $foreignSettings -PropertyType String -Force | Out-Null

# A group policy, or another vendor, already turned some of what we turn off
# off. Those stay theirs: -Remove leaves them, and takes back only ours.
$theirs = @(
  @{ Root = $edgeRoot; Name = "PasswordManagerEnabled" },
  @{ Root = $edgeRoot; Name = "AutofillCreditCardEnabled" },
  @{ Root = $chromeRoot; Name = "NativeMessagingUserLevelHosts" })
foreach ($policy in $theirs) {
  if (-not (Test-Path $policy.Root)) { New-Item -Path $policy.Root -Force | Out-Null }
  New-ItemProperty -Path $policy.Root -Name $policy.Name -Value 0 -PropertyType DWord -Force | Out-Null
}

# What was there before us, so the checks below see only what we add.
$chromeHad = @(ManagedIds $chromeRoot)
$edgeHad = @(ManagedIds $edgeRoot)

$serverUrl = "https://vault.example.test"
$token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456"
$joinSecret = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8"
$orgKey = "gpfywOP9ms6QtlYF65DLr2GSIBBe-lYsna8wlVbDQYE"
& $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey
# A second run must change nothing. What it says is checked with the app below.
$again = @(& $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey)
$again

$chromeList = Forcelist $chromeRoot
$edgeList = Forcelist $edgeRoot
Check "Chrome keeps the other vendor's extension" { $chromeList -contains $foreign }
Check "Chrome forces our extension exactly once" { @($chromeList | Where-Object { $_ -like "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;*" }).Count -eq 1 }
Check "Chrome forces nothing else of ours" { $chromeList.Count -eq 2 }
Check "Edge forces our extension exactly once" { @($edgeList | Where-Object { $_ -like "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;*" }).Count -eq 1 }
Check "Edge forces nothing else" { @($edgeList).Count -eq 1 }
Check "Nothing force-installs our own extension ID" { -not (@(@($chromeList) + @($edgeList)) -like "*$ownId*") }
Check "Chrome password manager off" { (Dword $chromeRoot "PasswordManagerEnabled") -eq 0 }
Check "Edge password manager off" { (Dword $edgeRoot "PasswordManagerEnabled") -eq 0 }
Check "Chrome takes native-messaging hosts from the machine only" { (Dword $chromeRoot "NativeMessagingUserLevelHosts") -eq 0 }
Check "Edge takes native-messaging hosts from the machine only" { (Dword $edgeRoot "NativeMessagingUserLevelHosts") -eq 0 }
Check "Chrome card autofill off" { (Dword $chromeRoot "AutofillCreditCardEnabled") -eq 0 }
Check "Address autofill untouched" { $null -eq (Dword $chromeRoot "AutofillAddressEnabled") }
Check "Firefox card autofill off" { (Dword $firefoxRoot "AutofillCreditCardEnabled") -eq 0 }
Check "Firefox address autofill untouched" { $null -eq (Dword $firefoxRoot "AutofillAddressEnabled") }
Check "It records the card policies it set" { (Dword $ownPolicies "Firefox.AutofillCreditCardEnabled") -eq 1 }
Check "It records the password manager and native-messaging policies it set" {
  (Dword $ownPolicies "Chrome.PasswordManagerEnabled") -eq 1 -and (Dword $ownPolicies "Edge.NativeMessagingUserLevelHosts") -eq 1
}
Check "It doesn't record the ones that were off already" {
  $null -eq (Dword $ownPolicies "Edge.PasswordManagerEnabled") -and
  $null -eq (Dword $ownPolicies "Edge.AutofillCreditCardEnabled") -and
  $null -eq (Dword $ownPolicies "Chrome.NativeMessagingUserLevelHosts")
}
Check "Firefox password manager off" { (Dword $firefoxRoot "PasswordManagerEnabled") -eq 0 }
Check "Firefox doesn't offer to save passwords" { (Dword $firefoxRoot "OfferToSaveLogins") -eq 0 }
Check "It records Firefox's password policies it set" {
  (Dword $ownPolicies "Firefox.PasswordManagerEnabled") -eq 1 -and (Dword $ownPolicies "Firefox.OfferToSaveLogins") -eq 1
}
Check "Firefox gets no extension" { -not (Test-Path "$firefoxRoot\Extensions") -and -not (Test-Path "$firefoxRoot\ExtensionSettings") }

# Pinned to the toolbar (DESIGN.md, "Pinned to the toolbar"): an entry of
# ours, the pin and nothing else, for the store ID and our own ID, added to
# the other vendor's extension settings in Chrome, and Edge's own string
# where there was none. The second run above changed nothing.
Check "Chrome pins our extension to the toolbar" { (SettingsEntry $chromeRoot "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") -eq $chromePin }
Check "Chrome pins a build loaded by hand too" { (SettingsEntry $chromeRoot $ownId) -eq $chromePin }
Check "Edge shows our extension on the toolbar" { (SettingsEntry $edgeRoot "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") -eq $edgePin }
Check "Edge shows a build loaded by hand too" { (SettingsEntry $edgeRoot $ownId) -eq $edgePin }
Check "Chrome keeps the other vendor's extension settings as they were" {
  (SettingsEntry $chromeRoot "*") -eq '{"blocked_permissions":["usb"]}' -and
  (SettingsEntry $chromeRoot "cccccccccccccccccccccccccccccccc") -eq '{"installation_mode":"blocked"}'
}
Check "Chrome's extension settings have no other entry of ours" {
  SameSet (SettingsIds $chromeRoot) @("*", "cccccccccccccccccccccccccccccccc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", $ownId)
}
Check "Edge's are ours alone, as a JSON string" {
  (Get-Item $edgeRoot).GetValueKind("ExtensionSettings") -eq [Microsoft.Win32.RegistryValueKind]::String -and
  (SameSet (SettingsIds $edgeRoot) @("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", $ownId))
}
Check "No extension settings key, which would hide another vendor's string" {
  -not (Test-Path "$chromeRoot\ExtensionSettings") -and -not (Test-Path "$edgeRoot\ExtensionSettings")
}

# -NoPin takes back our pins, and only ours, and still force-installs.
& $script -NoPin -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey | Out-Null
Check "-NoPin takes our pins out of Chrome's extension settings, and leaves the other vendor's as they were" {
  (SameSet (SettingsIds $chromeRoot) @("*", "cccccccccccccccccccccccccccccccc")) -and
  (SettingsEntry $chromeRoot "*") -eq '{"blocked_permissions":["usb"]}'
}
Check "-NoPin leaves Edge no extension settings, where only ours were" { $null -eq (RegValue $edgeRoot "ExtensionSettings") }
Check "-NoPin still forces our extension" { @(Forcelist $chromeRoot | Where-Object { $_ -like "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;*" }).Count -eq 1 }
& $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey | Out-Null
Check "Without -NoPin again, the pins are back" {
  (SettingsEntry $chromeRoot "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") -eq $chromePin -and (SettingsEntry $edgeRoot "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") -eq $edgePin
}

# Settings someone else set for our extension are theirs: left as they are,
# with a warning, and -NoPin leaves them too.
$theirsForOurs = '{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"runtime_blocked_hosts":["*://*.example.test"]}}'
New-ItemProperty -Path $chromeRoot -Name "ExtensionSettings" -Value $theirsForOurs -PropertyType String -Force | Out-Null
$said = Said { & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token }
Check "Someone else's settings for our extension stay as they were" {
  (SettingsEntry $chromeRoot "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") -eq '{"runtime_blocked_hosts":["*://*.example.test"]}'
}
Check "with a warning that it isn't pinned" { @($said -like "*isn't pinned to Chrome's toolbar*").Count -eq 1 }
Check "and the build loaded by hand is pinned beside them" { (SettingsEntry $chromeRoot $ownId) -eq $chromePin }
& $script -NoPin -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "-NoPin leaves them, and takes back only our pin" {
  (SameSet (SettingsIds $chromeRoot) @("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) -and
  (SettingsEntry $chromeRoot "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") -eq '{"runtime_blocked_hosts":["*://*.example.test"]}'
}

# A string that isn't JSON is left alone, with a warning saying what to add.
New-ItemProperty -Path $chromeRoot -Name "ExtensionSettings" -Value "{not json" -PropertyType String -Force | Out-Null
$said = Said { & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token }
Check "Extension settings that aren't JSON stay as they were" { (RegValue $chromeRoot "ExtensionSettings") -ceq "{not json" }
Check "with a warning naming what to add" { @($said -like "*can't read as JSON*aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*toolbar_pin*force_pinned*").Count -eq 1 }
& $script -NoPin -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "and -NoPin leaves them alone too" { (RegValue $chromeRoot "ExtensionSettings") -ceq "{not json" }

# The key form, which the browser reads over the string: another vendor's
# keys get ours beside them, and no string is written.
if ($null -ne (RegValue $edgeRoot "ExtensionSettings")) { Remove-ItemProperty -Path $edgeRoot -Name "ExtensionSettings" }
$edgeKey = "$edgeRoot\ExtensionSettings"
New-Item -Path "$edgeKey\cccccccccccccccccccccccccccccccc" -Force | Out-Null
New-ItemProperty -Path "$edgeKey\cccccccccccccccccccccccccccccccc" -Name "installation_mode" -Value "blocked" -PropertyType String -Force | Out-Null
New-Item -Path "$edgeKey\$ownId" -Force | Out-Null
New-ItemProperty -Path "$edgeKey\$ownId" -Name "toolbar_state" -Value "default_hidden" -PropertyType String -Force | Out-Null
$said = Said { & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token }
Check "Edge's key form gets our store extension's pin as a key of its own" {
  (RegValue "$edgeKey\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "toolbar_state") -ceq "force_shown" -and
  @((Get-Item "$edgeKey\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").GetValueNames()).Count -eq 1
}
Check "and no string, which the key would hide" { $null -eq (RegValue $edgeRoot "ExtensionSettings") }
Check "The other vendor's key stays as it was" { (RegValue "$edgeKey\cccccccccccccccccccccccccccccccc" "installation_mode") -eq "blocked" }
Check "Their setting for a build loaded by hand stays theirs, with a warning" {
  (RegValue "$edgeKey\$ownId" "toolbar_state") -eq "default_hidden" -and @($said -like "*isn't pinned to Edge's toolbar*").Count -eq 1
}
& $script -NoPin -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "-NoPin takes our key back and leaves theirs" {
  -not (Test-Path "$edgeKey\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") -and (Test-Path "$edgeKey\cccccccccccccccccccccccccccccccc") -and
  (RegValue "$edgeKey\$ownId" "toolbar_state") -eq "default_hidden"
}

# Back to the other vendor's string in Chrome, and nothing of anyone's in Edge.
Remove-Item -Path $edgeKey -Recurse -Force
New-ItemProperty -Path $chromeRoot -Name "ExtensionSettings" -Value $foreignSettings -PropertyType String -Force | Out-Null

# The organization's setting goes back to leave as is, so the install command
# loses its options: a run without them takes back only the card and address
# policies it set itself. Another vendor's Edge address policy stays.
New-ItemProperty -Path $edgeRoot -Name "AutofillAddressEnabled" -Value 0 -PropertyType DWord -Force | Out-Null
& $script -DisableCardAutofill -DisableAddressAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "Both off in Firefox with both options" {
  (Dword $firefoxRoot "AutofillCreditCardEnabled") -eq 0 -and (Dword $firefoxRoot "AutofillAddressEnabled") -eq 0
}
Check "Another vendor's policy isn't recorded as ours" { $null -eq (Dword $ownPolicies "Edge.AutofillAddressEnabled") }
& $script -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "Without the options, Chrome's card policy is taken back" { $null -eq (Dword $chromeRoot "AutofillCreditCardEnabled") }
Check "Without the options, Chrome's address policy is taken back" { $null -eq (Dword $chromeRoot "AutofillAddressEnabled") }
Check "Without the options, Firefox's are taken back" {
  $null -eq (Dword $firefoxRoot "AutofillCreditCardEnabled") -and $null -eq (Dword $firefoxRoot "AutofillAddressEnabled")
}
Check "Another vendor's Edge address policy stays" { (Dword $edgeRoot "AutofillAddressEnabled") -eq 0 }
Remove-ItemProperty -Path $edgeRoot -Name "AutofillAddressEnabled"
Check "Without the card and address options, Firefox's password manager is still off" { (Dword $firefoxRoot "PasswordManagerEnabled") -eq 0 }

# The organization keeps the browsers' password managers: a run with
# -KeepBrowserPasswordManager takes back Firefox's password policies, which
# this script set, and leaves another vendor's.
& $script -KeepBrowserPasswordManager -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "Kept, Firefox's password policies are taken back" {
  $null -eq (Dword $firefoxRoot "PasswordManagerEnabled") -and $null -eq (Dword $firefoxRoot "OfferToSaveLogins")
}
Check "and no longer recorded" {
  $null -eq (Dword $ownPolicies "Firefox.PasswordManagerEnabled") -and $null -eq (Dword $ownPolicies "Firefox.OfferToSaveLogins")
}
New-ItemProperty -Path $firefoxRoot -Name "OfferToSaveLogins" -Value 0 -PropertyType DWord -Force | Out-Null
& $script -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "Firefox password manager off again" { (Dword $firefoxRoot "PasswordManagerEnabled") -eq 0 }
Check "Another vendor's Firefox policy isn't recorded as ours" { $null -eq (Dword $ownPolicies "Firefox.OfferToSaveLogins") }
& $script -KeepBrowserPasswordManager -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
Check "Another vendor's Firefox policy stays" { (Dword $firefoxRoot "OfferToSaveLogins") -eq 0 }
Check "Ours goes" { $null -eq (Dword $firefoxRoot "PasswordManagerEnabled") }
Remove-ItemProperty -Path $firefoxRoot -Name "OfferToSaveLogins"
& $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey | Out-Null

# The extension's own settings: server address and enrollment token.
function Managed([string] $Root, [string] $Id, [string] $Sub, [string] $Name) {
  $path = "$Root\3rdparty\extensions\$Id\policy$Sub"
  if (-not (Test-Path $path)) { return $null }
  (Get-Item $path).GetValue($Name)
}
Check "Chrome extension gets the server address" { (Managed $chromeRoot "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "\environment" "base") -eq $serverUrl }
Check "Chrome extension gets the enrollment token" { (Managed $chromeRoot "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "" "enrollmentToken") -eq $token }
Check "Edge extension gets the enrollment token" { (Managed $edgeRoot "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "" "enrollmentToken") -eq $token }
Check "Chrome extension gets the join secret" { (Managed $chromeRoot "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "" "joinSecret") -eq $joinSecret }
Check "Edge extension gets the organization key fingerprint" { (Managed $edgeRoot "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" "" "orgKeyFingerprint") -eq $orgKey }
# A build loaded by hand has our own ID, so the same settings go there too.
Check "A Chrome extension loaded by hand gets the server address" { (Managed $chromeRoot $ownId "\environment" "base") -eq $serverUrl }
Check "A Chrome extension loaded by hand gets the enrollment token" { (Managed $chromeRoot $ownId "" "enrollmentToken") -eq $token }
Check "A Chrome extension loaded by hand gets the join secret" { (Managed $chromeRoot $ownId "" "joinSecret") -eq $joinSecret }
Check "A Chrome extension loaded by hand gets the organization key fingerprint" { (Managed $chromeRoot $ownId "" "orgKeyFingerprint") -eq $orgKey }
Check "An Edge extension loaded by hand gets the server address" { (Managed $edgeRoot $ownId "\environment" "base") -eq $serverUrl }
Check "An Edge extension loaded by hand gets the enrollment token" { (Managed $edgeRoot $ownId "" "enrollmentToken") -eq $token }
Check "An Edge extension loaded by hand gets the join secret" { (Managed $edgeRoot $ownId "" "joinSecret") -eq $joinSecret }
Check "An Edge extension loaded by hand gets the organization key fingerprint" { (Managed $edgeRoot $ownId "" "orgKeyFingerprint") -eq $orgKey }
# The settings go to our extensions only: each browser's store ID and our own.
Check "Chrome hands the settings to no other extension" {
  (@(ManagedIds $chromeRoot | Where-Object { $chromeHad -notcontains $_ } | Sort-Object) -join ",") -eq "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,$ownId"
}
Check "Edge hands the settings to no other extension" {
  (@(ManagedIds $edgeRoot | Where-Object { $edgeHad -notcontains $_ } | Sort-Object) -join ",") -eq "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,$ownId"
}
Check "Still nothing force-installs our own extension ID" { -not (@(@(Forcelist $chromeRoot) + @(Forcelist $edgeRoot)) -like "*$ownId*") }

# Bad values are refused before anything is written.
$refusedHttp = $false
try { & $script -ServerUrl "http://vault.example.test" } catch { $refusedHttp = $true }
Check "Plain HTTP server addresses are refused" { $refusedHttp }
$refusedToken = $false
try { & $script -EnrollmentToken "not-a-token" } catch { $refusedToken = $true }
Check "Malformed enrollment tokens are refused" { $refusedToken }
$refusedSecret = $false
try { & $script -JoinSecret "x'; calc" } catch { $refusedSecret = $true }
Check "Malformed join secrets are refused" { $refusedSecret }
$refusedOrgKey = $false
try { & $script -OrgKey "short" } catch { $refusedOrgKey = $true }
Check "Malformed organization key fingerprints are refused" { $refusedOrgKey }

# The script has no way to force-install anything but our IDs: its parameters
# are exactly these, so a new one needs a review of this check.
$allowed = "Browsers", "DisableCardAutofill", "DisableAddressAutofill", "KeepBrowserPasswordManager", "NoPin", "ServerUrl", "EnrollmentToken", "JoinSecret", "OrgKey", "AllowLocalVaults", "DisableAgentUpdates", "Remove"
$own = (Get-Command $script).Parameters.Keys | Where-Object { [System.Management.Automation.PSCmdlet]::CommonParameters -notcontains $_ -and [System.Management.Automation.PSCmdlet]::OptionalCommonParameters -notcontains $_ }
Check "Parameters are exactly the reviewed set" { -not (Compare-Object @($own | Sort-Object) @($allowed | Sort-Object)) }

# The desktop agent, when the agent's files are next to the script (Tier 2
# builds them into installer/windows/agent).
$installDir = Join-Path $env:ProgramFiles "PassBundle"
$hostName = "com.passbundle.agent"
$hostKeys = @(
  "HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\$hostName",
  "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\$hostName"
)
$runKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
$agentPolicy = "HKLM:\SOFTWARE\Policies\PassBundle\Agent"
$updateTask = "PassBundle agent update"
$haveAgent = Test-Path (Join-Path $PSScriptRoot "..\agent\passbundle-agent.exe")

# Reads one native-messaging frame (4-byte length, then JSON) within 15 seconds.
function Read-Frame([System.IO.Stream] $Stream) {
  $read = {
    param([int] $Count)
    $buffer = New-Object byte[] $Count
    $done = 0
    while ($done -lt $Count) {
      $task = $Stream.ReadAsync($buffer, $done, $Count - $done)
      if (-not $task.Wait(15000) -or $task.Result -eq 0) { return $null }
      $done += $task.Result
    }
    , $buffer
  }
  $length = & $read 4
  if ($null -eq $length) { return $null }
  $body = & $read ([BitConverter]::ToUInt32($length, 0))
  if ($null -eq $body) { return $null }
  [System.Text.Encoding]::UTF8.GetString($body)
}

if ($haveAgent) {
  # Not $name: PowerShell names ignore case, and Check's parameter is $Name.
  foreach ($file in "passbundle-agent.exe", "passbundle-agent-host.exe") {
    Check "The agent's $file is installed" { Test-Path (Join-Path $installDir $file) }
  }
  $manifestPath = Join-Path $installDir "$hostName.json"
  $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
  Check "The host's manifest names our host and its program" {
    $manifest.name -eq $hostName -and $manifest.type -eq "stdio" -and (Test-Path $manifest.path)
  }
  Check "The host allows our extensions (the two store IDs and our own) and nothing else" {
    -not (Compare-Object @($manifest.allowed_origins) @(
        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
        "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/",
        "chrome-extension://$ownId/"))
  }
  Check "The manifest has no byte-order mark" { [System.IO.File]::ReadAllBytes($manifestPath)[0] -eq [byte][char]"{" }
  foreach ($key in $hostKeys) {
    Check "The host is registered at $key" { (Get-Item $key).GetValue("") -eq $manifestPath }
  }
  Check "The agent starts at every sign-in" {
    (Get-Item $runKey).GetValue("PassBundle") -eq "`"$(Join-Path $installDir 'passbundle-agent.exe')`""
  }
  Check "The agent gets the server address" { (Get-Item $agentPolicy).GetValue("ServerUrl") -eq $serverUrl }
  Check "The app gets the organization key fingerprint, next to the server" { (Get-Item $agentPolicy).GetValue("OrgKeyFingerprint") -eq $orgKey }

  # Vaults that are only on this computer (DESIGN.md, "The managed setting
  # (piece 6)"): nothing without -AllowLocalVaults; with it, LocalVaults
  # "on", a string, next to the server; a run without it takes that away,
  # and leaves a value someone else set.
  Check "Without -AllowLocalVaults, nothing is written for local vaults" { $null -eq (RegValue $agentPolicy "LocalVaults") }
  & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey -AllowLocalVaults | Out-Null
  Check "With -AllowLocalVaults, the app's policy key has LocalVaults on, as a string, next to the server" {
    (RegValue $agentPolicy "LocalVaults") -ceq "on" -and
    (Get-Item $agentPolicy).GetValueKind("LocalVaults") -eq [Microsoft.Win32.RegistryValueKind]::String -and
    (RegValue $agentPolicy "ServerUrl") -eq $serverUrl
  }
  & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey | Out-Null
  Check "A run without -AllowLocalVaults takes the earlier on away" { $null -eq (RegValue $agentPolicy "LocalVaults") }
  New-ItemProperty -Path $agentPolicy -Name "LocalVaults" -Value "off" -PropertyType String -Force | Out-Null
  & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey | Out-Null
  Check "A LocalVaults someone else set stays theirs" { (RegValue $agentPolicy "LocalVaults") -ceq "off" }
  Remove-ItemProperty -Path $agentPolicy -Name "LocalVaults"
  $task = Get-ScheduledTask -TaskName $updateTask -ErrorAction SilentlyContinue
  Check "A SYSTEM task installs the agent's signed updates" {
    $task -and $task.Principal.UserId -eq "SYSTEM" -and $task.Actions[0].Arguments -eq "--update"
  }

  # The installed host reaches the installed agent, as the browser would start it.
  $agent = Start-Process -FilePath (Join-Path $installDir "passbundle-agent.exe") -PassThru
  $frame = $null
  for ($try = 0; $try -lt 20 -and -not $frame; $try++) {
    Start-Sleep -Milliseconds 500
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = Join-Path $installDir "passbundle-agent-host.exe"
    $startInfo.Arguments = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $hostProcess = [System.Diagnostics.Process]::Start($startInfo)
    $frame = Read-Frame $hostProcess.StandardOutput.BaseStream
    $hostProcess.StandardInput.Close()
    if (-not $hostProcess.WaitForExit(5000)) { $hostProcess.Kill() }
  }
  Check "The installed host reaches the running agent" { $frame -eq '{"command":"connected"}' }
  Stop-Process -Id $agent.Id -Force -ErrorAction SilentlyContinue

  # Updates off by the RMM's choice: no task, and the agent's policy says so.
  & $script -DisableAgentUpdates | Out-Null
  Check "With updates off there's no update task" { -not (Get-ScheduledTask -TaskName $updateTask -ErrorAction SilentlyContinue) }
  Check "With updates off the agent's policy says so" { (Get-Item $agentPolicy).GetValue("Updates") -eq 0 }
  & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
  Check "Updates come back on" {
    (Get-ScheduledTask -TaskName $updateTask -ErrorAction SilentlyContinue) -and $null -eq (Get-Item $agentPolicy).GetValue("Updates")
  }
} else {
  Write-Output "skip  no agent build next to the script; agent checks not run"
}

# The app, when its files are next to the script (Tier 2 builds them into installer/windows/app).
$haveApp = Test-Path (Join-Path $PSScriptRoot "..\app\passbundle.exe")
$shortcut = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\PassBundle.lnk"
# passbundle:// links, Duo's way back at sign-in: the machine's URL protocol,
# with the command the app registers itself (passbundle-apps, core/src/two_step.rs).
$linkKey = "HKLM:\SOFTWARE\Classes\passbundle"
$linkCommand = "`"$(Join-Path $installDir 'passbundle.exe')`" `"%1`""
$otherCommand = "`"C:\Other\passbundle.exe`" `"%1`""
if ($haveApp) {
  Check "The app is installed next to the agent" { Test-Path (Join-Path $installDir "passbundle.exe") }
  Check "The app's core is installed with it" { Test-Path (Join-Path $installDir "passbundle_core.dll") }
  Check "The Start menu has PassBundle" {
    (Test-Path $shortcut) -and ((New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath -eq (Join-Path $installDir "passbundle.exe"))
  }
  # passbundle:// links open the installed app for everyone here, and
  # Windows finds it for this person (their own classes over the machine's).
  Check "passbundle:// is a URL protocol on this machine" {
    (RegValue $linkKey "") -eq "URL:PassBundle" -and $null -ne (RegValue $linkKey "URL Protocol")
  }
  Check "passbundle:// links open the installed app" { (RegValue "$linkKey\shell\open\command" "") -eq $linkCommand }
  Check "Windows opens passbundle:// links with it for this person" {
    (RegValue "Registry::HKEY_CLASSES_ROOT\passbundle\shell\open\command" "") -eq $linkCommand
  }
  Check "The second install left the links as they were" { $again -contains "passbundle:// links already open the PassBundle app" }
  # It opens, from a folder of its own, and stays open.
  $data = Join-Path $env:TEMP "pb-installer-app"
  $app = Start-Process -FilePath (Join-Path $installDir "passbundle.exe") -PassThru -Environment @{ PB_DATA_DIR = $data; PB_SECRETS = "memory" }
  Start-Sleep -Seconds 8
  Check "The installed app opens and stays open" { -not $app.HasExited }
  Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
  Get-Process -Name "passbundle-agent" -ErrorAction SilentlyContinue | Stop-Process -Force

  # A passbundle:// link, opened as a browser hands one on, reaches the
  # installed app, which leaves it in the person's data folder for the copy
  # signing in and ends (passbundle-apps, core/src/two_step.rs, hand_over).
  $link = "passbundle://duo-callback?code=c0de&state=InstallerTest"
  $handed = Join-Path $env:LOCALAPPDATA "PassBundle\duo-callback.txt"
  if (Test-Path $handed) { Remove-Item -Path $handed -Force }
  try { Start-Process $link } catch { Write-Output "Windows didn't open the link: $_" }
  for ($try = 0; $try -lt 30 -and -not (Test-Path $handed); $try++) { Start-Sleep -Seconds 1 }
  if (Test-Path $handed) {
    Write-Output "The app was handed: $(Get-Content -Path $handed -Raw)"
  } else {
    # What started, and whether the app hands a link on when given it directly.
    Get-CimInstance Win32_Process -Filter "Name = 'passbundle.exe'" | ForEach-Object { Write-Output "Running: $($_.CommandLine)" }
    $direct = Start-Process -FilePath (Join-Path $installDir "passbundle.exe") -ArgumentList "`"$link`"" -PassThru
    $direct.WaitForExit(30000) | Out-Null
    Write-Output "Given the link directly, the app ended: $($direct.HasExited) (code $($direct.ExitCode)); handed: $(Test-Path $handed)"
    if (Test-Path $handed) { Write-Output "The app was handed: $(Get-Content -Path $handed -Raw)"; Remove-Item -Path $handed -Force }
  }
  Check "A passbundle:// link reaches the installed app" { (Test-Path $handed) -and (Get-Content -Path $handed -Raw) -eq $link }
  Get-Process -Name "passbundle", "passbundle-agent" -ErrorAction SilentlyContinue | Stop-Process -Force
  if (Test-Path $handed) { Remove-Item -Path $handed -Force }

  # Links that open another program: installing takes them back.
  Set-Item -Path "$linkKey\shell\open\command" -Value $otherCommand
  & $script -DisableCardAutofill -ServerUrl "$serverUrl/" -EnrollmentToken $token | Out-Null
  Check "Installing again makes passbundle:// links open the app again" { (RegValue "$linkKey\shell\open\command" "") -eq $linkCommand }
} else {
  Write-Output "skip  no app build next to the script; app checks not run"
}

if ($env:KK_SKIP_REMOVE -ne "1") {
  & $script -Remove
  Check "Remove keeps the other vendor's extension" { (Forcelist $chromeRoot) -contains $foreign }
  Check "Remove drops our Chrome extension" { -not ((Forcelist $chromeRoot) -like "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;*") }
  Check "Remove drops our Edge extension" { -not ((Forcelist $edgeRoot) -like "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;*") }
  Check "Remove takes our pins out of Chrome's extension settings, and keeps the other vendor's as they were" {
    (SameSet (SettingsIds $chromeRoot) @("*", "cccccccccccccccccccccccccccccccc")) -and
    (SettingsEntry $chromeRoot "cccccccccccccccccccccccccccccccc") -eq '{"installation_mode":"blocked"}'
  }
  Check "Remove leaves Edge no extension settings" { $null -eq (RegValue $edgeRoot "ExtensionSettings") -and -not (Test-Path "$edgeRoot\ExtensionSettings") }
  Check "Remove restores the password manager setting" { $null -eq (Dword $chromeRoot "PasswordManagerEnabled") }
  Check "Remove restores user-level native-messaging hosts" { $null -eq (Dword $edgeRoot "NativeMessagingUserLevelHosts") }
  Check "Remove leaves the policies a group policy or another vendor set" {
    -not ($theirs | Where-Object { (Dword $_.Root $_.Name) -ne 0 })
  }
  foreach ($policy in $theirs) { Remove-ItemProperty -Path $policy.Root -Name $policy.Name }
  Check "Remove drops the extension's settings" { -not (Test-Path "$chromeRoot\3rdparty\extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") }
  Check "Remove drops the Edge extension's settings" { -not (Test-Path "$edgeRoot\3rdparty\extensions\bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") }
  Check "Remove drops the settings for an extension loaded by hand, in Chrome" { -not (Test-Path "$chromeRoot\3rdparty\extensions\$ownId") }
  Check "Remove drops the settings for an extension loaded by hand, in Edge" { -not (Test-Path "$edgeRoot\3rdparty\extensions\$ownId") }
  Check "Remove drops Firefox's card policy" { $null -eq (Dword $firefoxRoot "AutofillCreditCardEnabled") }
  Check "Remove drops Firefox's password policies" {
    $null -eq (Dword $firefoxRoot "PasswordManagerEnabled") -and $null -eq (Dword $firefoxRoot "OfferToSaveLogins")
  }
  Check "Remove forgets which policies it set" { -not (Test-Path $ownPolicies) }
  if ($haveAgent) {
    Check "Remove uninstalls the agent" { -not (Test-Path $installDir) }
    Check "Remove unregisters the host" { -not ($hostKeys | Where-Object { Test-Path $_ }) }
    Check "Remove stops the agent starting at sign-in" { -not ((Get-Item $runKey).GetValueNames() -contains "PassBundle") }
    Check "Remove drops the update task" { -not (Get-ScheduledTask -TaskName $updateTask -ErrorAction SilentlyContinue) }
    Check "Remove drops the agent's policy" { -not (Test-Path $agentPolicy) }
  }
  if ($haveApp) {
    Check "Remove uninstalls the app" { -not (Test-Path (Join-Path $installDir "passbundle.exe")) }
    Check "Remove drops the Start menu shortcut" { -not (Test-Path $shortcut) }
    Check "Remove takes passbundle:// links away" { -not (Test-Path $linkKey) }
    Check "Windows has nothing to open passbundle:// links with" { -not (Test-Path "Registry::HKEY_CLASSES_ROOT\passbundle") }
    # Links that open another program aren't the script's: -Remove leaves them.
    New-Item -Path "$linkKey\shell\open\command" -Force | Out-Null
    Set-Item -Path "$linkKey\shell\open\command" -Value $otherCommand
    & $script -Remove | Out-Null
    Check "Remove leaves passbundle:// links that open another program" { (RegValue "$linkKey\shell\open\command" "") -eq $otherCommand }
    Remove-Item -Path $linkKey -Recurse -Force

    # The app without the agent: an RMM package with the app's folder and no
    # agent folder. The app reads the server and the organization key
    # fingerprint from the agent's policy key, so the script writes both
    # there for the app alone too, and -Remove takes them away. Until
    # November 21, 2026, only the agent's install wrote them, so the app had no
    # server and never enrolled anyone's account recovery.
    $appOnly = Join-Path $env:TEMP "pb-app-only"
    if (Test-Path $appOnly) { Remove-Item -Path $appOnly -Recurse -Force }
    New-Item -ItemType Directory -Path (Join-Path $appOnly "app") -Force | Out-Null
    Copy-Item -Path $script -Destination $appOnly
    Copy-Item -Path (Join-Path $PSScriptRoot "..\app\*") -Destination (Join-Path $appOnly "app") -Recurse
    $appOnlyScript = Join-Path $appOnly "Install-PassBundle.ps1"
    # What it says, its warning included, as text.
    $said = @(& $appOnlyScript -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey 3>&1 |
        ForEach-Object { if ($_ -is [System.Management.Automation.WarningRecord]) { $_.Message } else { "$_" } })
    Check "A package with the app alone says there's no desktop agent next to the script" { @($said -like "No desktop agent next to this script*").Count -eq 1 }
    Check "The app is installed alone" { Test-Path (Join-Path $installDir "passbundle.exe") }
    Check "without the agent: nothing starts it at sign-in, and no host is registered" {
      -not ((Get-Item $runKey).GetValueNames() -contains "PassBundle") -and -not ($hostKeys | Where-Object { Test-Path $_ })
    }
    Check "The app installed alone gets the server address" { (RegValue $agentPolicy "ServerUrl") -eq $serverUrl }
    Check "The app installed alone gets the organization key fingerprint, next to the server" { (RegValue $agentPolicy "OrgKeyFingerprint") -eq $orgKey }
    & $appOnlyScript -ServerUrl "$serverUrl/" -EnrollmentToken $token -JoinSecret $joinSecret -OrgKey $orgKey -AllowLocalVaults | Out-Null
    Check "The app installed alone gets LocalVaults on with -AllowLocalVaults" { (RegValue $agentPolicy "LocalVaults") -ceq "on" }
    & $appOnlyScript -Remove | Out-Null
    Check "Remove takes the app's server, organization key fingerprint, and LocalVaults away" { -not (Test-Path $agentPolicy) }
    Check "Remove uninstalls the app installed alone" { -not (Test-Path $installDir) }
    Remove-Item -Path $appOnly -Recurse -Force -ErrorAction SilentlyContinue
  }
  # Removing from one browser, and later from the other: each gets its own
  # back, and what's for every browser (the agent, the app, the machine's
  # PassBundle policy, Firefox's policies) stays until the last one goes.
  & $script -ServerUrl "$serverUrl/" -OrgKey $orgKey | Out-Null
  $said = @(& $script -Browsers Edge -Remove)
  Check "Remove for Edge alone leaves Chrome's" {
    $null -eq (Dword $edgeRoot "PasswordManagerEnabled") -and (Dword $chromeRoot "PasswordManagerEnabled") -eq 0
  }
  Check "Remove for Edge alone leaves Firefox's policies, and says why" {
    (Dword $firefoxRoot "PasswordManagerEnabled") -eq 0 -and @($said -like "PassBundle stays in Chrome*").Count -eq 1
  }
  if ($haveAgent -or $haveApp) {
    Check "Remove for Edge alone leaves the agent, the app, and the server they read" {
      (Test-Path $installDir) -and (RegValue $agentPolicy "ServerUrl") -eq $serverUrl
    }
  }
  if ($haveAgent) {
    Check "Remove for Edge alone takes Edge's native-messaging host and leaves Chrome's" {
      -not (Test-Path "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.passbundle.agent") -and
      (Test-Path "HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.passbundle.agent")
    }
  }
  & $script -Remove | Out-Null
  Check "Remove later takes Chrome's back" {
    $null -eq (Dword $chromeRoot "PasswordManagerEnabled") -and $null -eq (Dword $chromeRoot "NativeMessagingUserLevelHosts")
  }
  Check "and everything for every browser" {
    -not (Test-Path $installDir) -and -not (Test-Path $agentPolicy) -and $null -eq (Dword $firefoxRoot "PasswordManagerEnabled") -and
    -not ($hostKeys | Where-Object { Test-Path $_ })
  }
  # A server address with anything a browser or the app would read as more
  # than an address is refused, and nothing is written.
  foreach ($bad in "https://user:pass@vault.example.test", "https://vault.example.test`n", "https://vault.example.test/`"x", "https://vault.example.test?x=1", "http://vault.example.test") {
    $refused = $false
    try { & $script -ServerUrl $bad | Out-Null } catch { $refused = $true }
    Check "The server address $($bad.Trim()) is refused" { $refused -and $null -eq (Dword $chromeRoot "PasswordManagerEnabled") }
  }
  # Leave the policies applied for the browser check that follows.
  & $script -DisableCardAutofill | Out-Null
}

if ($failures) { Write-Output "$failures check(s) failed"; exit 1 }
Write-Output "all checks passed"
