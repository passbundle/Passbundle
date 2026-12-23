<#
.SYNOPSIS
  Sets PassBundle up on a Windows machine: browser policies and the desktop agent.

.DESCRIPTION
  Run once with admin rights, typically from an RMM. For each targeted browser it:
    - force-installs the PassBundle extension (IDs are fixed in this script, never passed in),
    - pins it to the toolbar, where people see whether PassBundle is locked,
      unless -NoPin (a run with -NoPin takes back the pin an earlier run set),
    - turns off the browser's own password saving and filling,
    - optionally turns off card and address autofill,
    - optionally gives the extension its server address and the client's
      enrollment token, join secret, and organization key fingerprint, so
      people join the client after they sign in (the extension asks first,
      and checks the organization's key against the fingerprint). A PassBundle
      extension loaded by hand gets the same settings, under PassBundle's own
      ID, which is fixed in this script too and never force-installed.
  Firefox gets the same password, card, and address policies under its own
  key, and nothing else: no extension (ours isn't signed by Mozilla yet). The
  password ones are Firefox's PasswordManagerEnabled and OfferToSaveLogins,
  both off unless -KeepBrowserPasswordManager. The key is the machine's
  (Mozilla documents it for Firefox and Firefox ESR), so it doesn't matter
  where Firefox is installed.
  With the agent's files in an "agent" folder next to this script, it also
  installs the desktop agent to Program Files: it starts at every sign-in,
  the browsers can reach it for Windows Hello unlock (our extensions only), and
  a SYSTEM task installs signed updates of the agent, its browser helper, and
  the app, all three together. Without them, policies only. It can run again,
  with the same files or newer ones, while people use the agent: it moves a
  running program aside instead of writing over it.
  With the app's files in an "app" folder next to this script, it installs the
  PassBundle app next to the agent, with a Start menu shortcut: the agent's
  tray opens it, and it starts the agent if it isn't running. passbundle://
  links, which Duo's way back at sign-in opens, open it for everyone on the
  machine.
  Whenever it installs the agent or the app, or both, it gives them the
  server address and the organization key fingerprint, in the machine policy
  key both read: the app signs in to that server, and enrolls people's
  account recovery only to that key. With either set, the computer is
  managed, and the app doesn't allow vaults that are only on it unless
  -AllowLocalVaults puts LocalVaults "on" in the same key (DESIGN.md, "The
  managed setting (piece 6)"). A run without it takes an earlier run's "on"
  away.
  Existing policies from other vendors are left alone: our extension and its
  pin are added to the force-install list and the extension settings already
  there, and nothing of theirs changes. Running it again changes nothing.

.EXAMPLE
  .\Install-PassBundle.ps1 -Browsers Edge,Chrome -DisableCardAutofill
.EXAMPLE
  .\Install-PassBundle.ps1 -ServerUrl https://vault.example.com -EnrollmentToken <token> -JoinSecret <secret> -OrgKey <fingerprint>
  (the MSP console's install command has all three)
.EXAMPLE
  .\Install-PassBundle.ps1 -ServerUrl https://vault.example.com -EnrollmentToken <token> -JoinSecret <secret> -OrgKey <fingerprint> -AllowLocalVaults
  (people may make vaults that are only on their computer; the console adds it when asked)
.EXAMPLE
  .\Install-PassBundle.ps1 -NoPin   # the extension isn't pinned to the toolbar
.EXAMPLE
  .\Install-PassBundle.ps1 -DisableAgentUpdates   # the RMM updates PassBundle instead
.EXAMPLE
  .\Install-PassBundle.ps1 -Remove
#>
[CmdletBinding()]
param(
  [ValidateSet("Edge", "Chrome")]
  [string[]] $Browsers = @("Edge", "Chrome"),
  [switch] $DisableCardAutofill,
  [switch] $DisableAddressAutofill,
  [switch] $KeepBrowserPasswordManager,
  # Leaves the extension unpinned: no ExtensionSettings entry of ours, and
  # the one an earlier run added is taken back.
  [switch] $NoPin,
  # The server the extension signs in to. HTTPS only, with no user name, and
  # the characters the Mac and Linux scripts take. \z, not $, which would let
  # a line break through at the end.
  [ValidatePattern('^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?\z')]
  [string] $ServerUrl,
  # The client's enrollment token, from the MSP console.
  [ValidatePattern('^[A-Za-z0-9_-]{43}\z')]
  [string] $EnrollmentToken,
  # The install command's join secret, which the server never sees: joins
  # prove they know it. See DESIGN.md, "Joins a hacked server can't forge".
  [ValidatePattern('^[A-Za-z0-9_-]{43}\z')]
  [string] $JoinSecret,
  # The fingerprint of the client's organization key, which the extension
  # and the app check before they escrow anything for account recovery.
  [ValidatePattern('^[A-Za-z0-9_-]{43}\z')]
  [string] $OrgKey,
  # People may make vaults that are only on this computer, which the server
  # never sees: without it, the app doesn't allow them wherever the server
  # or the key fingerprint is set.
  [switch] $AllowLocalVaults,
  # PassBundle (the agent, its browser helper, and the app) doesn't update
  # itself; the RMM pushes new versions instead.
  [switch] $DisableAgentUpdates,
  [switch] $Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# The only extensions this script can ever force-install. Placeholders until
# the store listings exist; the store assigns the real IDs.
$Extensions = @{
  Chrome = @{ Id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; UpdateUrl = "https://clients2.google.com/service/update2/crx" }
  Edge   = @{ Id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"; UpdateUrl = "https://edge.microsoft.com/extensionwebstorebase/v1/crx" }
}
# PassBundle's own extension ID, which a Chrome or Edge build loaded by hand
# has (from the public key in its manifest; passbundle-clients' brand.json,
# extension.chromiumId). It may reach the agent and gets the extension's
# managed settings, like the store IDs. It is never force-installed: it has
# no update URL, so it stays out of $Extensions. A browser gives this ID to
# anything loaded by hand with our public key, which takes developer mode and
# the person's own action on this machine; the same is true of a store ID.
# See DESIGN.md, "PassBundle's extension IDs".
$OwnExtension = "cenoidjoogmoieibpcokkafjnaabhokg"
$PolicyRoots = @{
  Chrome = "HKLM:\SOFTWARE\Policies\Google\Chrome"
  Edge   = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
}
# Our extension pinned to the toolbar, by each browser's ExtensionSettings
# policy: Chrome's field is toolbar_pin, Edge's toolbar_state. Our entry for
# an extension ID is this one field and nothing else, so it never installs,
# allows, or blocks anything. See DESIGN.md, "Pinned to the toolbar".
$Pins = @{
  Chrome = @{ Field = "toolbar_pin"; Value = "force_pinned" }
  Edge   = @{ Field = "toolbar_state"; Value = "force_shown" }
}
# Firefox takes the card and address autofill policies under the same names.
$FirefoxRoot = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
# Firefox's own password manager: PasswordManagerEnabled (also takes away
# about:logins and the passwords settings) and OfferToSaveLogins.
$FirefoxPasswordPolicies = @("PasswordManagerEnabled", "OfferToSaveLogins")
# The browser policies this script set itself, so -Remove, and a run without
# the card and address options, take back only those, never another vendor's
# or a group policy's. Each value is named "<browser>.<policy>". See
# DESIGN.md, "Addresses and cards".
$OwnPolicies = "HKLM:\SOFTWARE\PassBundle\BrowserPolicies"

# The desktop agent. See DESIGN.md, "Desktop agent" and "Biometric unlock".
$AgentSource = Join-Path $PSScriptRoot "agent"
$InstallDir = Join-Path $env:ProgramFiles "PassBundle"
$AgentFiles = @("passbundle-agent.exe", "passbundle-agent-host.exe")
# The native-messaging host's name: brand.json's nativeMessagingHost.
$HostName = "com.passbundle.agent"
$HostRoots = @{
  Chrome = "HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts"
  Edge   = "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts"
}
$RunKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
$RunName = "PassBundle"
$AgentPolicy = "HKLM:\SOFTWARE\Policies\PassBundle\Agent"
$UpdateTask = "PassBundle agent update"
# Where the update task puts an update together and keeps one that waits for
# nothing to run from $InstallDir (passbundle-apps, agent/src/swap.rs).
$UpdateWork = Join-Path $env:ProgramFiles ".PassBundle-agent-update"

# Our app (passbundle-apps), next to the agent: the tray's "Open PassBundle"
# finds it there, and it finds the agent. See DESIGN.md, "Clients".
$AppSource = Join-Path $PSScriptRoot "app"
$AppShortcut = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\PassBundle.lnk"
# passbundle:// links, which Duo's way back at sign-in opens (DESIGN.md,
# "Two-step login in the apps"), as the machine's own URL protocol, so they
# open the app installed here for everyone. When Duo starts, the app writes
# the same key for the person (HKEY_CURRENT_USER, which Windows reads first)
# only where links don't open it already.
$LinkKey = "HKLM:\SOFTWARE\Classes\passbundle"

function Set-Dword([string] $Path, [string] $Name, [int] $Value) {
  if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
  New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

# Turns a browser policy off (password saving, card and address autofill, or
# native-messaging hosts from the person's own registry) and records that this
# script did, unless it was off already by someone else's choice, which stays
# theirs.
function Set-OwnAutofillPolicy([string] $Browser, [string] $Root, [string] $Name) {
  $record = "$Browser.$Name"
  $ours = (Test-Path $OwnPolicies) -and ((Get-Item $OwnPolicies).GetValueNames() -contains $record)
  if (-not $ours -and (Test-Path $Root) -and ((Get-Item $Root).GetValue($Name)) -eq 0) { return }
  Set-Dword $Root $Name 0
  Set-Dword $OwnPolicies $record 1
}

# Takes back a policy this script set, if it's still as the script left it,
# and forgets it. Anyone else's stays.
function Remove-OwnAutofillPolicy([string] $Browser, [string] $Root, [string] $Name) {
  $record = "$Browser.$Name"
  if (-not ((Test-Path $OwnPolicies) -and ((Get-Item $OwnPolicies).GetValueNames() -contains $record))) { return }
  if ((Test-Path $Root) -and ((Get-Item $Root).GetValue($Name)) -eq 0) {
    Remove-ItemProperty -Path $Root -Name $Name
  }
  Remove-ItemProperty -Path $OwnPolicies -Name $record
}

# Card and address autofill, as the options say: off, or taken back where this
# script turned them off before.
function Set-AutofillPolicies([string] $Browser, [string] $Root) {
  foreach ($policy in @(
      @{ Name = "AutofillCreditCardEnabled"; Off = [bool] $DisableCardAutofill },
      @{ Name = "AutofillAddressEnabled"; Off = [bool] $DisableAddressAutofill })) {
    if ($policy.Off) { Set-OwnAutofillPolicy $Browser $Root $policy.Name }
    else { Remove-OwnAutofillPolicy $Browser $Root $policy.Name }
  }
}

function Get-ForcelistEntries([string] $Path) {
  if (-not (Test-Path $Path)) { return @() }
  $item = Get-Item -Path $Path
  foreach ($name in $item.GetValueNames()) {
    [pscustomobject]@{ Name = $name; Value = [string] $item.GetValue($name) }
  }
}

function Add-ForcedExtension([string] $Browser) {
  $ext = $Extensions[$Browser]
  $path = Join-Path $PolicyRoots[$Browser] "ExtensionInstallForcelist"
  $entries = @(Get-ForcelistEntries $path)
  if ($entries | Where-Object { $_.Value -like "$($ext.Id);*" -or $_.Value -eq $ext.Id }) { return }
  if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
  $used = @($entries | Where-Object { $_.Name -match '^\d+$' } | ForEach-Object { [int] $_.Name })
  $next = 1
  while ($used -contains $next) { $next++ }
  New-ItemProperty -Path $path -Name "$next" -Value "$($ext.Id);$($ext.UpdateUrl)" -PropertyType String -Force | Out-Null
}

# Settings the browser hands our extension (chrome.storage.managed), under the
# extension's own policy key, which no other vendor uses. A browser's store
# extension gets them, and so does a build loaded by hand, under our own ID.
function Get-ManagedExtensionIds([string] $Browser) {
  @($Extensions[$Browser].Id, $OwnExtension)
}

function Get-ManagedPolicyPath([string] $Browser, [string] $Id) {
  Join-Path $PolicyRoots[$Browser] "3rdparty\extensions\$Id\policy"
}

function Set-ManagedSettings([string] $Browser) {
  foreach ($id in @(Get-ManagedExtensionIds $Browser)) {
    $path = Get-ManagedPolicyPath $Browser $id
    if ($ServerUrl) {
      $environment = Join-Path $path "environment"
      if (-not (Test-Path $environment)) { New-Item -Path $environment -Force | Out-Null }
      New-ItemProperty -Path $environment -Name "base" -Value $ServerUrl.TrimEnd("/") -PropertyType String -Force | Out-Null
    }
    if ($EnrollmentToken) {
      if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
      New-ItemProperty -Path $path -Name "enrollmentToken" -Value $EnrollmentToken -PropertyType String -Force | Out-Null
    }
    if ($JoinSecret) {
      if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
      New-ItemProperty -Path $path -Name "joinSecret" -Value $JoinSecret -PropertyType String -Force | Out-Null
    }
    if ($OrgKey) {
      if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
      New-ItemProperty -Path $path -Name "orgKeyFingerprint" -Value $OrgKey -PropertyType String -Force | Out-Null
    }
  }
}

function Remove-ManagedSettings([string] $Browser) {
  foreach ($id in @(Get-ManagedExtensionIds $Browser)) {
    $extensionKey = Split-Path (Get-ManagedPolicyPath $Browser $id) -Parent
    if (Test-Path $extensionKey) { Remove-Item -Path $extensionKey -Recurse -Force }
  }
}

function Remove-ForcedExtension([string] $Browser) {
  $ext = $Extensions[$Browser]
  $path = Join-Path $PolicyRoots[$Browser] "ExtensionInstallForcelist"
  foreach ($entry in @(Get-ForcelistEntries $path)) {
    if ($entry.Value -like "$($ext.Id);*" -or $entry.Value -eq $ext.Id) {
      Remove-ItemProperty -Path $path -Name $entry.Name
    }
  }
}

# Pinned to the toolbar. The ExtensionSettings policy comes in two forms on
# Windows, and a browser reads either: a JSON string (REG_SZ) named
# ExtensionSettings under its policy key, as group policy writes it, or a key
# of that name with a key for each extension ID, as Microsoft's guide to the
# policy writes it. Where both are there, the browser reads the key and not
# the string (Chromium, components/policy/core/common/registry_dict.cc reads
# a key's values, then its keys over them). So our entries go where the
# browser reads them: into the key when there is one, and otherwise into the
# string, another vendor's or a new one. A new one is always the string,
# never the key, so what group policy or another vendor writes later
# replaces our entries rather than our key hiding theirs. Our entries are
# under our IDs only (the browser's store ID, and our own for a build loaded
# by hand), and an entry already under one of them that isn't exactly our
# pin is someone else's and stays as it is. Nothing else in the policy is
# changed. See DESIGN.md, "Pinned to the toolbar".

# Our entry for one extension ID: the pin's field, and nothing else.
function New-PinEntry([hashtable] $Pin) {
  $entry = [ordered]@{}
  $entry[$Pin.Field] = $Pin.Value
  [pscustomobject] $entry
}

# True when an entry from the JSON string is exactly our pin.
function Test-PinEntry($Entry, [hashtable] $Pin) {
  if ($Entry -isnot [System.Management.Automation.PSCustomObject]) { return $false }
  $fields = @($Entry.PSObject.Properties)
  $fields.Count -eq 1 -and $fields[0].Name -ceq $Pin.Field -and
    $fields[0].Value -is [string] -and $fields[0].Value -ceq $Pin.Value
}

# True when an extension ID's key, in the key form, is exactly our pin: that
# one value, a string, and no keys under it.
function Test-PinKey([string] $Path, [hashtable] $Pin) {
  $item = Get-Item -Path $Path
  $names = @($item.GetValueNames())
  $names.Count -eq 1 -and $names[0] -eq $Pin.Field -and
    $item.GetValueKind($Pin.Field) -eq [Microsoft.Win32.RegistryValueKind]::String -and
    [string] $item.GetValue($Pin.Field) -ceq $Pin.Value -and $item.SubKeyCount -eq 0
}

# The ExtensionSettings JSON string under $Root: $null where there's none,
# the policy as an object, or $false where there's one this script can't read
# as a JSON object, which it leaves alone.
function Read-SettingsString([string] $Root) {
  if (-not (Test-Path $Root)) { return $null }
  $item = Get-Item -Path $Root
  if ($item.GetValueNames() -notcontains "ExtensionSettings") { return $null }
  $kind = $item.GetValueKind("ExtensionSettings")
  if ($kind -notin @([Microsoft.Win32.RegistryValueKind]::String, [Microsoft.Win32.RegistryValueKind]::ExpandString)) { return $false }
  try {
    $settings = ConvertFrom-Json -InputObject ([string] $item.GetValue("ExtensionSettings")) -ErrorAction Stop
  } catch {
    return $false
  }
  if ($settings -isnot [System.Management.Automation.PSCustomObject]) { return $false }
  $settings
}

function Write-SettingsString([string] $Root, $Settings) {
  if (-not (Test-Path $Root)) { New-Item -Path $Root -Force | Out-Null }
  $json = ConvertTo-Json -InputObject $Settings -Depth 100 -Compress
  New-ItemProperty -Path $Root -Name "ExtensionSettings" -Value $json -PropertyType String -Force | Out-Null
}

# What to add by hand to pin our extensions where this script can't, as JSON.
function Get-PinAdvice([string] $Browser) {
  $pin = $Pins[$Browser]
  (@(Get-ManagedExtensionIds $Browser) | ForEach-Object { "`"$_`": {`"$($pin.Field)`": `"$($pin.Value)`"}" }) -join ", "
}

function Set-ToolbarPin([string] $Browser) {
  $pin = $Pins[$Browser]
  $root = $PolicyRoots[$Browser]
  $key = Join-Path $root "ExtensionSettings"
  if (Test-Path $key) {
    foreach ($id in @(Get-ManagedExtensionIds $Browser)) {
      $idKey = Join-Path $key $id
      if (-not (Test-Path $idKey)) {
        New-Item -Path $idKey -Force | Out-Null
        New-ItemProperty -Path $idKey -Name $pin.Field -Value $pin.Value -PropertyType String -Force | Out-Null
      } elseif (-not (Test-PinKey $idKey $pin)) {
        Write-Warning "$idKey has someone else's settings for PassBundle's extension, which stay as they are, so it isn't pinned to $Browser's toolbar. Add $($pin.Field) = $($pin.Value) to them to pin it."
      }
    }
    return
  }
  $settings = Read-SettingsString $root
  if ($settings -is [bool]) {
    Write-Warning "$root has an ExtensionSettings value this script can't read as JSON, so it's left alone, and PassBundle isn't pinned to $Browser's toolbar. Add $(Get-PinAdvice $Browser) to it to pin it, or run this with -NoPin."
    return
  }
  if ($null -eq $settings) { $settings = [pscustomobject]@{} }
  $changed = $false
  foreach ($id in @(Get-ManagedExtensionIds $Browser)) {
    $there = $settings.PSObject.Properties[$id]
    if (-not $there) {
      $settings | Add-Member -NotePropertyName $id -NotePropertyValue (New-PinEntry $pin)
      $changed = $true
    } elseif (-not (Test-PinEntry $there.Value $pin)) {
      Write-Warning "$root's ExtensionSettings has someone else's settings for PassBundle's extension $id, which stay as they are, so it isn't pinned to $Browser's toolbar. Add `"$($pin.Field)`": `"$($pin.Value)`" to them to pin it."
    }
  }
  if ($changed) { Write-SettingsString $root $settings }
}

# Takes back our pins, in either form: under our IDs, each entry that is
# exactly our pin. Everything else stays; a JSON string with nothing left in
# it goes.
function Remove-ToolbarPin([string] $Browser) {
  $pin = $Pins[$Browser]
  $root = $PolicyRoots[$Browser]
  $key = Join-Path $root "ExtensionSettings"
  $ids = @(Get-ManagedExtensionIds $Browser)
  if (Test-Path $key) {
    foreach ($id in $ids) {
      $idKey = Join-Path $key $id
      if ((Test-Path $idKey) -and (Test-PinKey $idKey $pin)) { Remove-Item -Path $idKey -Recurse -Force }
    }
  }
  $settings = Read-SettingsString $root
  if ($null -eq $settings -or $settings -is [bool]) { return }
  $ours = @($ids | Where-Object { $settings.PSObject.Properties[$_] -and (Test-PinEntry $settings.PSObject.Properties[$_].Value $pin) })
  if (-not $ours) { return }
  foreach ($id in $ours) { $settings.PSObject.Properties.Remove($id) }
  if (@($settings.PSObject.Properties).Count -eq 0) {
    Remove-ItemProperty -Path $root -Name "ExtensionSettings"
  } else {
    Write-SettingsString $root $settings
  }
}

function Test-AgentSource {
  -not ($AgentFiles | Where-Object { -not (Test-Path (Join-Path $AgentSource $_)) })
}

# Ends the programs with these names, for everyone signed in, and waits until
# they have: Windows keeps a program's files in use until it ends.
function Stop-Programs([string[]] $Names) {
  $running = @(Get-Process -Name $Names -ErrorAction SilentlyContinue)
  if (-not $running) { return }
  $running | Stop-Process -Force
  $running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
}

# A name beside $Path that nothing has yet: "<name>.<time>.<Kind>".
function Get-UnusedName([string] $Path, [string] $Kind) {
  $time = (Get-Date).ToUniversalTime().ToString("yyyyMMddHHmmssfff")
  $unused = "$Path.$time.$Kind"
  for ($n = 2; (Test-Path -LiteralPath $unused); $n++) { $unused = "$Path.$time-$n.$Kind" }
  $unused
}

# Removes the agent's programs that earlier runs moved aside (and the single
# "<name>.old" that versions of this script before November 2026 left), and a
# new copy that a run cut off partway left. Windows won't remove one that
# still runs: it stays, and a later run tries again.
function Remove-AsideFiles {
  foreach ($name in $AgentFiles) {
    @(Get-ChildItem -LiteralPath $InstallDir -File |
        Where-Object { $_.Name -eq "$name.old" -or $_.Name -like "$name.*.old" -or $_.Name -like "$name.*.new" }) |
      Remove-Item -Force -ErrorAction SilentlyContinue
  }
}

# Puts the agent's programs that are in $From in place, all of them or none.
# Windows won't let a running program be replaced or deleted, but it lets one
# be renamed. The agent runs from $InstallDir for each person signed in, a
# browser may have started the host, and a copy of either that an earlier run
# moved aside may still run. So these programs are never written over: each
# one that changed is copied in beside the installed one, the installed one
# is moved aside to a name no run used before, and the new one takes its
# name. One that's the same is left as it is. If a step fails, the steps done
# are undone, last first, so the installed programs stay as they were and
# keep running, and the script stops and says what to do. Last, what earlier
# runs moved aside goes, unless it still runs. See DESIGN.md, "Running it
# again while PassBundle runs".
function Install-AgentFiles([string] $From) {
  $changes = @()
  try {
    $changes = @(foreach ($name in $AgentFiles) {
        $source = Join-Path $From $name
        $target = Join-Path $InstallDir $name
        if (-not (Test-Path -LiteralPath $source)) { continue }
        $there = Test-Path -LiteralPath $target
        if ($there -and (Get-FileHash -LiteralPath $target).Hash -eq (Get-FileHash -LiteralPath $source).Hash) { continue }
        [pscustomobject]@{
          Source     = $source
          Target     = $target
          There      = $there
          New        = (Get-UnusedName $target "new")
          Old        = (Get-UnusedName $target "old")
          MovedAside = $false
          MovedIn    = $false
        }
      })
    foreach ($change in $changes) {
      Copy-Item -LiteralPath $change.Source -Destination $change.New
    }
    foreach ($change in $changes) {
      if ($change.There) {
        Move-Item -LiteralPath $change.Target -Destination $change.Old
        $change.MovedAside = $true
      }
      Move-Item -LiteralPath $change.New -Destination $change.Target
      $change.MovedIn = $true
    }
  } catch {
    $failed = $_.Exception.Message
    $restored = $true
    for ($i = $changes.Count - 1; $i -ge 0; $i--) {
      $change = $changes[$i]
      try {
        if ($change.MovedIn) { Move-Item -LiteralPath $change.Target -Destination $change.New }
        if ($change.MovedAside) { Move-Item -LiteralPath $change.Old -Destination $change.Target }
      } catch {
        $restored = $false
        $failed += " Putting $($change.Target) back failed too: $($_.Exception.Message)"
        continue
      }
      if (Test-Path -LiteralPath $change.New) { Remove-Item -LiteralPath $change.New -Force -ErrorAction SilentlyContinue }
    }
    if ($restored) {
      throw "PassBundle's desktop agent couldn't be put in place: $failed Its programs are as they were, and an agent that's running keeps working. Sign out of Windows and back in (everyone signed in to this computer), or restart it, then run this script again."
    }
    throw "PassBundle's desktop agent couldn't be put in place: $failed Restart this computer, then run this script again. Until it has run, people who sign in may not get the agent."
  }
  Remove-AsideFiles
}

function Install-Agent {
  if (-not (Test-Path $InstallDir)) { New-Item -Path $InstallDir -ItemType Directory | Out-Null }
  Install-AgentFiles $AgentSource

  # The native-messaging host, for our extensions only: the store IDs and
  # our own, each fixed in this script.
  $agentExtensions = @($Extensions.Values | ForEach-Object { $_.Id }) + $OwnExtension
  $manifest = Join-Path $InstallDir "$HostName.json"
  $json = [ordered]@{
    name            = $HostName
    description     = "PassBundle desktop agent"
    path            = Join-Path $InstallDir "passbundle-agent-host.exe"
    type            = "stdio"
    allowed_origins = @($agentExtensions | ForEach-Object { "chrome-extension://$_/" } | Sort-Object)
  } | ConvertTo-Json
  # UTF-8 without a byte-order mark, which browsers' JSON parsers expect.
  [System.IO.File]::WriteAllText($manifest, $json, (New-Object System.Text.UTF8Encoding $false))
  foreach ($browser in $Browsers) {
    $key = Join-Path $HostRoots[$browser] $HostName
    if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
    Set-Item -Path $key -Value $manifest
  }

  # Every person who signs in gets their own agent.
  New-ItemProperty -Path $RunKey -Name $RunName -Value "`"$(Join-Path $InstallDir 'passbundle-agent.exe')`"" -PropertyType String -Force | Out-Null

  # The agent's own settings. The server and the organization key
  # fingerprint, which the app reads too, are Set-ServerAndOrgKey's.
  if (-not (Test-Path $AgentPolicy)) { New-Item -Path $AgentPolicy -Force | Out-Null }
  if ($DisableAgentUpdates) {
    Set-Dword $AgentPolicy "Updates" 0
    if (Get-ScheduledTask -TaskName $UpdateTask -ErrorAction SilentlyContinue) {
      Unregister-ScheduledTask -TaskName $UpdateTask -Confirm:$false
    }
    # And no update waiting to go in.
    if (Test-Path $UpdateWork) { Remove-Item -Path $UpdateWork -Recurse -Force }
  } else {
    if ((Get-Item $AgentPolicy).GetValueNames() -contains "Updates") { Remove-ItemProperty -Path $AgentPolicy -Name "Updates" }
    # Signed updates, daily and at startup, with the rights to replace the
    # agent, its host, and the app, which go in together when nothing runs
    # from $InstallDir. The task runs the agent by its full path; the agent
    # checks each release's signature itself, and changes only folders only
    # administrators can change (see agent/README.md in passbundle-apps).
    $action = New-ScheduledTaskAction -Execute (Join-Path $InstallDir "passbundle-agent.exe") -Argument "--update"
    $triggers = @((New-ScheduledTaskTrigger -Daily -At "3:17am"), (New-ScheduledTaskTrigger -AtStartup))
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Register-ScheduledTask -TaskName $UpdateTask -Action $action -Trigger $triggers -Principal $principal -Settings $settings -Force | Out-Null
  }
  Write-Output "Installed the PassBundle desktop agent to $InstallDir; it starts when people next sign in"
}

# The server and the organization key fingerprint, in the machine policy key
# that the agent and the app both read (passbundle-apps, core/src/managed.rs),
# where only administrators and SYSTEM write. Written whenever this script
# installs the agent or the app, so the app installed without the agent signs
# in to the organization's server too, and enrolls people's account recovery
# at unlock only to the one organization key named here (DESIGN.md,
# "Enrolling at unlock", "Our apps"). -Remove takes them away with the key.
function Set-ServerAndOrgKey {
  if (-not (Test-Path $AgentPolicy)) { New-Item -Path $AgentPolicy -Force | Out-Null }
  if ($ServerUrl) {
    New-ItemProperty -Path $AgentPolicy -Name "ServerUrl" -Value $ServerUrl.TrimEnd("/") -PropertyType String -Force | Out-Null
  }
  if ($OrgKey) {
    New-ItemProperty -Path $AgentPolicy -Name "OrgKeyFingerprint" -Value $OrgKey -PropertyType String -Force | Out-Null
  }
  if ($AllowLocalVaults) {
    New-ItemProperty -Path $AgentPolicy -Name "LocalVaults" -Value "on" -PropertyType String -Force | Out-Null
  } else {
    Remove-LocalVaultsOn
  }
}

# Whether vaults that are only on this computer are allowed (DESIGN.md, "The
# managed setting (piece 6)"): where ServerUrl or OrgKeyFingerprint is set,
# the app allows them only with LocalVaults "on", which -AllowLocalVaults
# writes next to them. Any run without it takes away the "on" an earlier run
# wrote, whatever it installs; another value someone set there is theirs.
function Remove-LocalVaultsOn {
  if ((Test-Path $AgentPolicy) -and ((Get-Item $AgentPolicy).GetValue("LocalVaults") -ceq "on")) {
    Remove-ItemProperty -Path $AgentPolicy -Name "LocalVaults"
  }
}

function Test-AppSource {
  Test-Path (Join-Path $AppSource "passbundle.exe")
}

# The command Windows runs for a passbundle:// link: the app, then the link,
# as the app registers it itself (passbundle-apps, core/src/two_step.rs).
function Get-LinkCommand {
  "`"$(Join-Path $InstallDir 'passbundle.exe')`" `"%1`""
}

# True when passbundle:// links already open the app installed here.
function Test-LinkHandler {
  $command = Join-Path $LinkKey "shell\open\command"
  if (-not (Test-Path $command)) { return $false }
  $key = Get-Item $LinkKey
  $opens = (Get-Item $command).GetValue("") -eq (Get-LinkCommand)
  $protocol = $key.GetValue("") -eq "URL:PassBundle" -and $key.GetValueNames() -contains "URL Protocol"
  $opens -and $protocol
}

# passbundle:// links open the app installed here, for everyone on this
# machine, wherever they opened before. With the same app, nothing changes.
function Set-LinkHandler {
  if (Test-LinkHandler) {
    Write-Output "passbundle:// links already open the PassBundle app"
    return
  }
  $command = Join-Path $LinkKey "shell\open\command"
  if (-not (Test-Path $command)) { New-Item -Path $command -Force | Out-Null }
  Set-Item -Path $LinkKey -Value "URL:PassBundle"
  New-ItemProperty -Path $LinkKey -Name "URL Protocol" -Value "" -PropertyType String -Force | Out-Null
  Set-Item -Path $command -Value (Get-LinkCommand)
  Write-Output "passbundle:// links open the PassBundle app, for everyone on this machine"
}

# Takes passbundle:// links away from the app installed here. A handler that
# opens another program isn't this script's, and stays.
function Remove-LinkHandler {
  $command = Join-Path $LinkKey "shell\open\command"
  if ((Test-Path $command) -and (Get-Item $command).GetValue("") -eq (Get-LinkCommand)) {
    Remove-Item -Path $LinkKey -Recurse -Force
  }
}

# Copies the app's own files (not the agent's) over the installed ones. Windows
# can hold a file for a moment after the app has ended (a data file it mapped
# into memory, or a virus scan reading it), so a file in use is tried again
# for up to 15 seconds before the script stops and says what to do.
function Copy-AppFiles {
  $items = @(Get-ChildItem -LiteralPath $AppSource -Force | Where-Object { $AgentFiles -notcontains $_.Name })
  $deadline = (Get-Date).AddSeconds(15)
  while ($true) {
    try {
      $items | Copy-Item -Destination $InstallDir -Recurse -Force -ErrorAction Stop
      return
    } catch {
      if ($_.Exception -isnot [System.IO.IOException]) { throw }
      if ((Get-Date) -ge $deadline) {
        throw "PassBundle's app couldn't be put in place: $($_.Exception.Message) Close PassBundle for everyone signed in to this computer, or restart it, then run this script again."
      }
      Start-Sleep -Milliseconds 500
    }
  }
}

function Install-App {
  if (-not (Test-Path $InstallDir)) { New-Item -Path $InstallDir -ItemType Directory | Out-Null }
  # The app's files can't be replaced while it runs. It's a window: whoever
  # had it open opens it again from the tray or the Start menu.
  Stop-Programs "passbundle"
  # A release's folder holds the agent's programs too. They may be running,
  # so they go in as the agent's own do, never copied over.
  Install-AgentFiles $AppSource
  Copy-AppFiles
  $shell = New-Object -ComObject WScript.Shell
  $link = $shell.CreateShortcut($AppShortcut)
  $link.TargetPath = Join-Path $InstallDir "passbundle.exe"
  $link.WorkingDirectory = $InstallDir
  $link.Description = "PassBundle"
  $link.Save()
  Write-Output "Installed the PassBundle app to $InstallDir, with a Start menu shortcut"
  Set-LinkHandler
}

function Remove-Agent {
  Stop-Programs "passbundle", "passbundle-agent", "passbundle-agent-host"
  if (Test-Path $AppShortcut) { Remove-Item -Path $AppShortcut -Force }
  Remove-LinkHandler
  if (Get-ScheduledTask -TaskName $UpdateTask -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $UpdateTask -Confirm:$false
  }
  if ((Get-Item $RunKey).GetValueNames() -contains $RunName) { Remove-ItemProperty -Path $RunKey -Name $RunName }
  foreach ($root in $HostRoots.Values) {
    $key = Join-Path $root $HostName
    if (Test-Path $key) { Remove-Item -Path $key -Recurse -Force }
  }
  $policyRoot = Split-Path $AgentPolicy -Parent
  if (Test-Path $policyRoot) { Remove-Item -Path $policyRoot -Recurse -Force }
  if (Test-Path $InstallDir) { Remove-Item -Path $InstallDir -Recurse -Force }
  if (Test-Path $UpdateWork) { Remove-Item -Path $UpdateWork -Recurse -Force }
  Write-Output "Removed the PassBundle desktop agent and app"
}

if (-not $Remove) {
  $withAgent = Test-AgentSource
  $withApp = Test-AppSource
  if ($withAgent) {
    Install-Agent
  } else {
    Write-Warning "No desktop agent next to this script ($AgentSource): no tray or Windows Hello."
  }
  # Before the app's files, where the agent's install wrote them before: when
  # the app's files can't go in yet (the script stops and says so), the agent
  # installed above still has its server.
  if ($withAgent -or $withApp) {
    Set-ServerAndOrgKey
  } else {
    Remove-LocalVaultsOn
    if ($AllowLocalVaults) {
      Write-Warning "-AllowLocalVaults is for the app, and this run installs neither the app nor the agent, so nothing was written for it."
    }
  }
  if ($withApp) { Install-App }
}

foreach ($browser in $Browsers) {
  $root = $PolicyRoots[$browser]
  if ($Remove) {
    Remove-ForcedExtension $browser
    Remove-ToolbarPin $browser
    Remove-ManagedSettings $browser
    foreach ($name in "PasswordManagerEnabled", "AutofillCreditCardEnabled", "AutofillAddressEnabled", "NativeMessagingUserLevelHosts") {
      Remove-OwnAutofillPolicy $browser $root $name
    }
    $hostKey = Join-Path $HostRoots[$browser] $HostName
    if (Test-Path $hostKey) { Remove-Item -Path $hostKey -Recurse -Force }
    Write-Output "Removed PassBundle policies for $browser"
    continue
  }

  Add-ForcedExtension $browser
  if ($NoPin) { Remove-ToolbarPin $browser } else { Set-ToolbarPin $browser }
  Set-ManagedSettings $browser
  # Native-messaging hosts from the machine only: Chrome and Edge look in
  # HKCU before HKLM, so a program running as the person could otherwise
  # register its own com.passbundle.agent, which enrollment hands the user key.
  Set-OwnAutofillPolicy $browser $root "NativeMessagingUserLevelHosts"
  if (-not $KeepBrowserPasswordManager) { Set-OwnAutofillPolicy $browser $root "PasswordManagerEnabled" }
  Set-AutofillPolicies $browser $root
  Write-Output "Applied PassBundle policies for $browser"
}

# -Remove for some browsers takes away only theirs. The desktop agent, the
# app, the machine's PassBundle policy, and Firefox's policies are for every
# browser, so they go only once no other browser has our extension forced.
$keptIn = @(if ($Remove) {
    foreach ($browser in @($PolicyRoots.Keys | Where-Object { $Browsers -notcontains $_ })) {
      $ext = $Extensions[$browser]
      $forced = @(Get-ForcelistEntries (Join-Path $PolicyRoots[$browser] "ExtensionInstallForcelist")) |
        Where-Object { $_.Value -like "$($ext.Id);*" -or $_.Value -eq $ext.Id }
      if ($forced) { $browser }
    }
  })
if ($Remove -and $keptIn) {
  Write-Output "PassBundle stays in $($keptIn -join ' and '), so the desktop agent, the app, and Firefox's policies stay too. Run -Remove for every browser to remove them."
} elseif ($Remove) {
  Remove-Agent
}

# Firefox: its password manager, and card and address autofill, as the
# options say. A run with -KeepBrowserPasswordManager takes back the password
# policies this script set before, as a run without the card and address
# options takes those back.
if ($Remove -and $keptIn) {
  # Left as they are (above).
} elseif ($Remove) {
  foreach ($name in $FirefoxPasswordPolicies + @("AutofillCreditCardEnabled", "AutofillAddressEnabled")) {
    Remove-OwnAutofillPolicy "Firefox" $FirefoxRoot $name
  }
  # A browser this run wasn't for keeps its record, for a -Remove that is.
  if ((Test-Path $OwnPolicies) -and -not (Get-Item $OwnPolicies).GetValueNames()) { Remove-Item -Path $OwnPolicies -Force }
  $ownRoot = Split-Path $OwnPolicies -Parent
  if ((Test-Path $ownRoot) -and -not (Get-ChildItem $ownRoot) -and -not (Get-Item $ownRoot).GetValueNames()) {
    Remove-Item -Path $ownRoot -Force
  }
} else {
  foreach ($name in $FirefoxPasswordPolicies) {
    if ($KeepBrowserPasswordManager) { Remove-OwnAutofillPolicy "Firefox" $FirefoxRoot $name }
    else { Set-OwnAutofillPolicy "Firefox" $FirefoxRoot $name }
  }
  Set-AutofillPolicies "Firefox" $FirefoxRoot
  if (-not $KeepBrowserPasswordManager -or $DisableCardAutofill -or $DisableAddressAutofill) {
    Write-Output "Applied PassBundle policies for Firefox"
  }
}
