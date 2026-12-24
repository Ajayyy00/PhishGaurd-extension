[CmdletBinding()]
param([ValidateSet('Create','Register','Close')][string]$Action)
$ErrorActionPreference='Stop'
$homeOpt=Join-Path $env:LOCALAPPDATA 'PhishGuardResearch\restoration-f716a73'
$native='HKCU:\Software\Google\Chrome\NativeMessagingHosts\org.phishguard.restoration'
$manifest=Join-Path $homeOpt 'host.json'
if($Action -eq 'Create'){
 if((Test-Path -LiteralPath $native) -or (Test-Path -LiteralPath $homeOpt)){throw 'Already present'}
 $null=New-Item -ItemType Directory -Path $homeOpt
 $acl=Get-Acl -LiteralPath $homeOpt
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 Set-Acl -LiteralPath $homeOpt -AclObject $acl
 exit 0
}
if((Get-Item -LiteralPath $homeOpt).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){throw 'Unexpected link'}
if($Action -eq 'Register'){
 if((Test-Path -LiteralPath $native) -or !(Test-Path -LiteralPath "$homeOpt\clearance") -or (Test-Path -LiteralPath "$homeOpt\CLOSED")){throw 'No register'}
 & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe /out:"$homeOpt\bridge.exe" "$PSScriptRoot\Host.cs"
 if($LASTEXITCODE){throw 'Native host compile failed'}
 @{name='org.phishguard.restoration';description='PhishGuard bounded session';path="$homeOpt\bridge.exe";type='stdio';allowed_origins=@('chrome-extension://cgpglcjipdbjohglbfmlehlgcpkihogc/')} | ConvertTo-Json | Set-Content -Encoding ascii $manifest
 $null=New-Item -Path $native
 Set-Item -LiteralPath $native -Value $manifest
 if((Get-Item -LiteralPath $native).GetValue('') -ne $manifest){throw 'Registration mismatch'}
}
if($Action -eq 'Close' -and (Test-Path -LiteralPath $native)){
 $entry=Get-Item -LiteralPath $native
 if($entry.GetValue('') -ne $manifest -or $entry.ValueCount -ne 1 -or $entry.SubKeyCount){throw 'Registration changed'}
 Remove-Item -LiteralPath $native
 if(Test-Path -LiteralPath $native){throw 'Removal failed'}
}
