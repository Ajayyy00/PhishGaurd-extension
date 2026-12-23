# PowerShell 7. Separate identity, consent and installation from the bounded test.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Install','Repair','Health','Uninstall')][string]$Action,[switch]$Login,[switch]$Consent)
$ErrorActionPreference='Stop'
$base=[IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'PhishGuardResearch\final-local-v1'))
$native='HKCU:\Software\Google\Chrome\NativeMessagingHosts\org.phishguard.final1'
$loginKey='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$name='PhishGuardFinal1'
$py=[IO.Path]::GetFullPath("$PSScriptRoot\..\..\..\optimize-venv\Scripts\python.exe")
$script="$PSScriptRoot\companion\persistent.py"
$pythonw="$base\venv\Scripts\pythonw.exe"
$arguments="-E -s -B ""$script"" serve"
$command="""$pythonw"" $arguments"
$manifest="$base\host.json"
$tag='9a96f6f-phishguard-final-local-v1'
function Test-FinalOwnership {
 if(!(Test-Path -LiteralPath $base)){throw 'Installation absent'}
 foreach($dir in @($base,(Split-Path $base))){
  if((Get-Item -LiteralPath $dir -Force).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){throw 'Link refused'}
 }
 if((Get-Content -LiteralPath "$base\installation" -Raw).Trim() -ne $tag){throw 'Ownership mismatch'}
 if((Test-Path $native) -and ((Get-Item $native).GetValue('') -ne $manifest -or (Get-Item $native).ValueCount -ne 1 -or (Get-Item $native).SubKeyCount)){throw 'Native host collision'}
 $installed=(Get-Item $loginKey).GetValue($name)
 if($installed -and $installed -ne $command){throw 'Foreign startup command'}
}
function Test-FinalReady {
 & "$base\venv\Scripts\python.exe" -E -s -B $script health 2>$null
 if($LASTEXITCODE){throw 'Local service unavailable'}
 if(!(Test-Path $native) -or (Get-Item $native).GetValue('') -ne $manifest){throw 'Bridge missing'}
}
function Remove-FinalLocal {
 Test-FinalOwnership
 Set-Content -LiteralPath "$base\stop" -Value 'closed'
 if((Get-Item $loginKey).GetValue($name) -eq $command){Remove-ItemProperty -LiteralPath $loginKey -Name $name}
 if(Test-Path $native){Remove-Item -LiteralPath $native}
 $until=(Get-Date).AddSeconds(65)
 while(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object {$_.ExecutablePath -eq $pythonw -or $_.CommandLine -like "*$script* serve*"}){
   if((Get-Date) -gt $until){throw 'Service still stopping. No files removed.'}
   Start-Sleep -Milliseconds 350
 }
 Test-FinalOwnership
 $expected=[IO.Path]::GetFullPath("$env:LOCALAPPDATA\PhishGuardResearch\final-local-v1")
 if((Resolve-Path -LiteralPath $base).Path -ne $expected){throw 'Unexpected root'}
 if(Get-ChildItem -LiteralPath $base -Force -Recurse -Attributes ReparsePoint){throw 'Unexpected link under install'}
 Remove-Item -LiteralPath $base -Recurse -Force
 if(Test-Path -LiteralPath $base){throw 'Removal incomplete'}
}
if($Action -eq 'Health'){Test-FinalOwnership; Test-FinalReady; return}
if(!$Consent){throw 'Confirm this per-user installation change with -Consent'}
if($Action -eq 'Uninstall'){Remove-FinalLocal;return}
& $py -E -s -B $script preflight
if($LASTEXITCODE){throw 'Separate current continuing-use receipt required'}
if($Action -eq 'Repair'){
 Test-FinalOwnership
 if((Get-Item $loginKey).GetValue($name) -eq $command){$Login=$true}
 Remove-FinalLocal
}
if((Test-Path $base) -or (Test-Path $native) -or (Get-Item $loginKey).GetValue($name)){throw 'Existing installation or registration'}

 $null=New-Item -ItemType Directory -Path $base
 $acl=Get-Acl -LiteralPath $base
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 Set-Acl -LiteralPath $base -AclObject $acl

Set-Content -LiteralPath "$base\installation" -Value $tag
try {
 & $py -E -s -B -m venv --without-pip "$base\venv"
 if($LASTEXITCODE){throw 'Environment creation failed'}
 Copy-Item -LiteralPath (Join-Path (Split-Path (Split-Path $py)) 'Lib\site-packages\optimization-runtime.pth') -Destination "$base\venv\Lib\site-packages\"
 & "$base\venv\Scripts\python.exe" -E -s -B $script stage
 if($LASTEXITCODE){throw 'Provisioning failed'}
 & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe /define:CONTINUING /out:"$base\bridge.exe" "$PSScriptRoot\companion\Host.cs"
 if($LASTEXITCODE){throw 'Host compilation failed'}
 @{name='org.phishguard.final1';description='PhishGuard reference';path="$base\bridge.exe";type='stdio';allowed_origins=@('chrome-extension://kgjbmgphclooboodlmfpdkpnmbcgbicl/')} | ConvertTo-Json | Set-Content -Encoding utf8NoBOM $manifest
 $null=New-Item -Path $native
 Set-Item -LiteralPath $native -Value $manifest
 if($Login){New-ItemProperty -LiteralPath $loginKey -Name $name -PropertyType String -Value $command | Out-Null}
 $service=Start-Process -FilePath $pythonw -ArgumentList $arguments -WindowStyle Hidden -PassThru
 for($i=0;$i -lt 60;$i++){
   Start-Sleep -Seconds 1
   if($service.HasExited){throw 'Startup failed'}
   try{Test-FinalReady;Write-Output "Load unpacked from $base\extension";return}catch{}
 }
 throw 'Health check timed out'
} catch {
 Remove-FinalLocal
 throw
}
