#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param(
 [ValidateSet('青简','清风','小狼毫','微信','搜狗','百度','手心','讯飞','水杉')]
 [string]$Ime,
 [switch]$Clean,
 [string]$LogPath,
 [string]$Baseline
)
$ErrorActionPreference='Stop'
# 这些特征只决定报告范围。禁止将扫描命中直接用作操作目标。
$rules=[ordered]@{
 青简='青简|Qingjian'
 清风='清风输入法|WindInput'
 小狼毫='小狼毫|Weasel|\bRime\b|rime\.weasel'
 微信='微信输入法|微信键盘|WeType|WeChatInput|WeixinInput'
 搜狗='搜狗拼音|搜狗输入法|SogouInput|SogouPY|SogouPinyin|sogou_cloudagent|sogoupy_srv|(?:fastpdf|kfastpic|kdiskmgr|kwallpaper|kzip)_sogou|SogouTSF'
 百度='百度拼音|百度输入法|BaiduPinyin|com\.baidu\.input'
 手心='手心输入法|PalmInput|PalmIME'
 讯飞='讯飞输入法|讯飞语音输入法|iFlyInput|iFlyIME|iFly Info Tek|iFlyTsfIme|XunfeiInput'
 水杉='水杉输入法|Metasequoia[ _-]?IME|MSIME[-_ ]Windows'
}
$folders=@('Qingjian','WindInput','Rime','Rime\Weasel','Weasel','WeType','WeType Project','WeTypeInstallReport','Tencent\WeType','WeChatInput','SogouInput','SogouPY','SogouInput.ppup','SogouInput.store.user','SogouInput.tc','Sogou\SogouInput','BaiduPinyin','Baidu\BaiduPinyin','com.baidu.input','PalmInput','PalmIME','iFlyInput','iFlyIME','iFly Info Tek','iFly Info Tek\iFlyIME','MetasequoiaIme')
# 仅允许当前用户的独立产品目录或同名软件叶键。共享词库、通用厂商树、扩展和系统项不在此表。
$allow=@{
 青简=@('Qingjian')
 小狼毫=@('Rime\Weasel')
 微信=@('WeTypeInstallReport','Tencent\WeType')
 搜狗=@('SogouInput','SogouPY','Sogou\SogouInput')
 百度=@('BaiduPinyin','Baidu\BaiduPinyin','com.baidu.input')
 讯飞=@('iFlyIME','iFlyInput','iFly Info Tek\iFlyIME')
 水杉=@('MetasequoiaIme')
}
function Add-Finding($OwnerName,$Kind,$Location,$Reason){
 $findings.Add([pscustomobject]@{Owner=$OwnerName;Kind=$Kind;Path=$Location;Reason=$Reason})
}
function Find-Product($Kind,[string]$Location,[string]$Info,[bool]$Active=$false){
 $value="$Location $Info"
 if($value -notmatch $pattern){return}
 foreach($product in $rules.Keys){
  if($value -match $rules[$product]){
   if($Active){$blocked[$product]=$true}
   if(!$Ime -or $Ime -eq $product){Add-Finding $product $Kind $Location "仅线索，匹配 $($Matches[0])。$Info"}
  }
 }
 if($value -match 'biz_notify\.exe' -and $value -notmatch $rules['搜狗']){
  Add-Finding '待核实' $Kind $Location 'biz_notify.exe 名称不足以判定归属'
 }
}
function Get-Children($Location){
 if(Test-Path -LiteralPath $Location){Get-ChildItem -LiteralPath $Location -Force}
}
function Read-Section($Name,[scriptblock]$Code){
 try{& $Code}catch{
  $script:incomplete=$true
  Add-Finding '系统' '读取失败' $Name $_.Exception.Message
 }
}
function Test-LocalPath([string]$PathName){
 if($PathName -notmatch '^[a-z]:\\' -or $PathName.Substring(2).Contains(':')){return $false}
 $drive=[IO.DriveInfo]::new($PathName.Substring(0,3))
 return $drive.DriveType -eq 'Fixed'
}
function Test-PlainDirectory([string]$Location){
 if(!(Test-LocalPath $Location)){return $false}
 $dir=Get-Item -LiteralPath $Location -Force
 if(!$dir.PSIsContainer){return $false}
 while($dir){
  if($dir.Attributes -band [IO.FileAttributes]::ReparsePoint){return $false}
  $dir=$dir.Parent
 }
 return $true
}
function Get-Targets([string]$Product){
 if(!$Product -or !$allow.ContainsKey($Product)){return}
 foreach($part in $allow[$Product]){
  foreach($base in $privateRoots){
   $pathName=Join-Path $base $part
   if((Test-Path -LiteralPath $pathName -PathType Container) -and (Test-PlainDirectory $pathName)){
    [pscustomobject]@{Owner=$Product;Kind='隔离目录';Path=$pathName;Reason="用户应用数据目录精确匹配 $part，原地改名，可恢复"}
   }
  }
  $regPath="HKCU:\Software\$part"
  if((Test-Path -LiteralPath $regPath) -and (Get-Item -LiteralPath $regPath).SubKeyCount -eq 0){
   [pscustomobject]@{Owner=$Product;Kind='删除软件叶键';Path=$regPath;Reason="当前用户独立产品键精确匹配 $part，无子键，先备份"}
  }
 }
}
function Read-Installation{
 foreach($root in $roots){
  $win="$root\Microsoft\Windows\CurrentVersion"
  foreach($key in Get-Children "$win\Uninstall"){
   Find-Product '卸载记录' $key.Name "$($key.GetValue('DisplayName')) $($key.GetValue('InstallLocation')) $($key.GetValue('UninstallString'))" $true
  }
  foreach($part in 'Run','RunOnce','Policies\Explorer\Run'){
   if(Test-Path -LiteralPath "$win\$part"){
    $key=Get-Item -LiteralPath "$win\$part"
    foreach($n in $key.GetValueNames()){Find-Product '启动项' "$($key.Name) → $n" $key.GetValue($n)}
   }
  }
 }
 foreach($proc in Get-CimInstance Win32_Process){
  Find-Product '进程' "$($proc.Name) PID=$($proc.ProcessId)" $proc.ExecutablePath $true
 }
 foreach($service in Get-CimInstance Win32_Service){
  Find-Product '服务' $service.Name "$($service.DisplayName) $($service.State) $($service.PathName)" $true
 }
 foreach($task in Get-ScheduledTask){
  foreach($action in $task.Actions){Find-Product '计划任务' "$($task.TaskPath)$($task.TaskName)" "$($action.Execute) $($action.Arguments)" ($task.State -eq 'Running')}
 }
}
function Read-Components{
 $servers=@{}
 $script:registered=@{}
 $classRoots=@('HKLM:\Software\Classes','HKCU:\Software\Classes')
 if([Environment]::Is64BitOperatingSystem){
  $classRoots+=@('HKLM:\Software\Classes\WOW6432Node','HKCU:\Software\Classes\WOW6432Node')
 }
 foreach($root in $classRoots){
  foreach($cls in Get-Children "$root\CLSID"){
   $id=$cls.PSChildName
   foreach($sub in 'InprocServer32','LocalServer32'){
    $server=$cls.OpenSubKey($sub)
    if(!$server){continue}
    try{
     $pathName=[string]$server.GetValue('')
     $info="$($cls.GetValue('')) $pathName"
     if($sub -eq 'InprocServer32' -and $pathName){
      $registered[$id]="$($registered[$id]) $pathName"
     }
     if($info -match $pattern){
      $servers[$id]="$($servers[$id]) $info"
      Find-Product 'COM（只读）' $server.Name $info
     }
    }finally{$server.Dispose()}
   }
  }
 }
 foreach($root in $roots){
  foreach($tip in Get-Children "$root\Microsoft\CTF\TIP"){
   $id=$tip.PSChildName
   $info="$($tip.GetValue('')) $($servers[$id])"
   if($info -match $pattern){Find-Product 'TSF（只读）' $tip.Name $info $true}
   else{Add-Finding '待核实' 'TIP 标识（只读）' $tip.Name '未匹配已知产品，请对照当前用户列表'}
  }
  foreach($part in 'Windows\CurrentVersion\Shell Extensions\Approved','Windows\CurrentVersion\PreviewHandlers'){
   $pathName="$root\Microsoft\$part"
   if(Test-Path -LiteralPath $pathName){
    $key=Get-Item -LiteralPath $pathName
    foreach($n in $key.GetValueNames()){Find-Product 'Shell / 预览' "$($key.Name) → $n" "$($key.GetValue($n)) $($servers[$n])"}
   }
  }
  foreach($item in Get-Children "$root\Classes"){Find-Product '文件关联' $item.Name ''}
 }
}
function Read-Files{
 foreach($root in $roots){
  foreach($part in $folders){
   if(Test-Path -LiteralPath "$root\$part"){Find-Product '软件注册表' "$root\$part" ''}
  }
  foreach($item in Get-Children $root){Find-Product '软件注册表一级项' $item.Name ''}
 }
 foreach($base in $scanRoots){
  if(!(Test-LocalPath $base)){continue}
  foreach($item in Get-Children $base){
   Find-Product '目录或文件' $item.FullName '' ($item.PSIsContainer -and $base -in $programRoots)
  }
  foreach($part in $folders){
   $pathName=Join-Path $base $part
   if((Test-Path -LiteralPath $pathName -PathType Container) -and (Test-PlainDirectory $pathName)){
    Find-Product '软件目录' $pathName '' ($base -in $programRoots)
    foreach($file in Get-Children $pathName){
     if($file.Name -match $pattern -or $file.Extension -in '.dll','.exe'){
      Find-Product '目录内组件' $file.FullName '' ($file.Extension -in '.dll','.exe')
     }
    }
   }
  }
 }
}
function Read-Settings{
 $tips=@(Get-WinUserLanguageList | ForEach-Object {$_.InputMethodTips} | Where-Object {$_})
 $override=Get-WinDefaultInputMethodOverride
 $default=if($override.InputMethodTip){[string]$override.InputMethodTip}else{[string]$override}
 $script:snapshot=[ordered]@{Tips=$tips;Default=$default;Keys=@{}}
 Add-Finding '系统' '当前键盘' ($tips -join ', ') '设置 → 语言 → 语言选项 → 键盘，核对常用输入法'
 Add-Finding '系统' '默认覆盖' $default '为空时随语言列表。可在高级键盘设置中手动选择'
 if($default -and $default -notin $tips){Add-Finding '系统' '疑似失效默认项' $default '当前键盘中没有此项，请核对是否已卸载'}
 foreach($tip in @($tips)+@($default)){
  if($tip -match ':(\{[0-9a-f-]{36}\})(\{[0-9a-f-]{36}\})'){
   $cls=$Matches[1];$profile=$Matches[2]
   $found=$false
   foreach($root in $roots){
    foreach($lang in Get-Children "$root\Microsoft\CTF\TIP\$cls\LanguageProfile"){
     if(Test-Path -LiteralPath "$($lang.PSPath)\$profile"){$found=$true}
    }
   }
   if(!$registered[$cls]){Add-Finding '系统' '需核对 TIP 组件' $tip '未发现对应 COM InprocServer32，可能已卸载'}
   if(!$found){Add-Finding '系统' '疑似失效 TIP' $tip '未找到对应语言配置，核对安装状态及默认覆盖'}
  }elseif($tip -match ':([0-9a-f]{8})$'){
   if(!(Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layouts\$($Matches[1])")){
    Add-Finding '系统' '未找到键盘布局' $tip '请在语言选项中核对'
   }
  }
 }
 foreach($pathName in 'HKCU:\Control Panel\Input Method\Hot Keys','HKCU:\Keyboard Layout\Toggle','HKCU:\Software\Microsoft\CTF\HotKeys','HKCU:\Software\Microsoft\CTF\PreservedKey'){
  if(!(Test-Path -LiteralPath $pathName)){continue}
  $keys=@(Get-Item -LiteralPath $pathName)+@(Get-ChildItem -LiteralPath $pathName -Recurse)
  foreach($key in $keys){
   foreach($n in $key.GetValueNames()){
    $value=$key.GetValue($n)
    if($value -is [byte[]]){$value=[BitConverter]::ToString($value)}
    $snapshot.Keys["$($key.Name) → $n"]=[string]$value
   }
  }
 }
 Add-Finding '系统' 'Ctrl+Space 等快捷键' '高级键盘设置 → 输入语言热键' '对照测试前日志和实际按键效果，按个人习惯恢复。未设置基线时无法推断原配置'
 if($Baseline){
  $prior=(Get-Content -LiteralPath $Baseline -Raw -Encoding UTF8 | ConvertFrom-Json).Settings
  if(!$prior -or !$prior.Keys){throw '基线没有有效设置'}
  foreach($tip in $prior.Tips){if($tip -notin $tips){Add-Finding '系统' '键盘已消失' $tip '与基线不同，可在语言选项重新添加'}}
  if($prior.Default -ne $default){Add-Finding '系统' '默认覆盖变化' $default "原值 $($prior.Default)"}
  $names=@($snapshot.Keys.Keys)+@($prior.Keys.PSObject.Properties.Name)
  foreach($n in ($names | Sort-Object -Unique)){
   if($n -and $prior.Keys.$n -cne $snapshot.Keys[$n]){Add-Finding '系统' '快捷键变化' $n "$($prior.Keys.$n) → $($snapshot.Keys[$n])"}
  }
 }
}
function Test-Blocked($Product){
 return (!$Product -or $incomplete -or $blocked[$Product] -or !$allow.ContainsKey($Product))
}
function Invoke-Target($Item){
 # 在确认后再次从固定根目录生成目标，拒绝外部输入的路径。
 if(Test-Blocked $Ime){throw '安装、占用或扫描状态不允许清理'}
 $exact=@(Get-Targets $Ime | Where-Object {$_.Kind -eq $Item.Kind -and $_.Path -eq $Item.Path -and $_.Owner -eq $Item.Owner})
 if($exact.Count -ne 1){throw '目标已变化或不属于所选产品'}
 $target=$exact[0].Path
 $suffix=[guid]::NewGuid().ToString('N')
 if($Item.Kind -eq '隔离目录'){
  $newName=(Split-Path -Leaf $target)+".ime-backup-$suffix"
  Rename-Item -LiteralPath $target -NewName $newName -ErrorAction Stop
  return "已隔离为 $target.ime-backup-$suffix"
 }
 if($Item.Kind -ne '删除软件叶键'){throw '不支持此操作'}
 if(!$privateRoots.Count){throw '缺少本地备份路径'}
 $file=Join-Path $privateRoots[0] "ime-backup-$suffix.reg"
 if(!(Test-PlainDirectory $privateRoots[0])){throw '备份路径不可用'}
 $native=$target.Replace('HKCU:\','HKCU\')
 $reg=Join-Path ([Environment]::SystemDirectory) 'reg.exe'
 & $reg export $native $file | Out-Null
 if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $file -PathType Leaf)){throw '导出失败，不删除'}
 $text=[IO.File]::ReadAllText($file)
 if(!$text.Contains('['+$native.Replace('HKCU\','HKEY_CURRENT_USER\')+']')){throw '备份校验失败，不删除'}
 Write-Host "备份：$file"
 # DeleteSubKey 在新增子键时失败，不递归。
 [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($native.Substring(5),$true)
 return "已删除叶键，备份 $file"
}
function Save-Log{
 if(!$LogPath){return}
 $obj=[ordered]@{Time=(Get-Date -Format o);Ime=$Ime;Admin=$admin;Settings=$snapshot;Results=$findings.ToArray()}
 $json=ConvertTo-Json -InputObject $obj -Depth 8
 $stream=[IO.File]::Open($LogPath,'CreateNew','Write','None')
 try{
  $bytes=[Text.Encoding]::UTF8.GetBytes($json)
  $stream.Write($bytes,0,$bytes.Length)
 }finally{$stream.Dispose()}
 Write-Host "日志已保存：$LogPath"
}
if($env:OS -ne 'Windows_NT'){throw '仅适用于 Windows 10 / 11'}
if([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess){throw '请用 64 位 PowerShell，以同时检查两个注册视图'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if($identity.User.Value -in 'S-1-5-18','S-1-5-19','S-1-5-20'){throw '请使用本人账户运行'}
$admin=([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "管理员：$admin。查看受保护的任务、服务或进程路径可能需要管理员权限。清理仅针对当前用户。"
if($Clean -and !$Ime){throw '清理时必须通过 -Ime 指定一款输入法'}
foreach($p in @($Baseline,$LogPath)){
 if($p -and !(Test-LocalPath $p)){throw '请使用本地固定磁盘绝对路径'}
}
if($LogPath -and (Test-Path -LiteralPath $LogPath)){throw '日志已存在，请指定新文件名'}
$pattern=($rules.Values -join '|')+'|biz_notify\.exe'
$roots=@('HKLM:\Software','HKCU:\Software')
if([Environment]::Is64BitOperatingSystem){$roots+=@('HKLM:\Software\WOW6432Node','HKCU:\Software\WOW6432Node')}
$privateRoots=@([Environment]::GetFolderPath('LocalApplicationData'),[Environment]::GetFolderPath('ApplicationData')) | Where-Object {$_ -and (Test-LocalPath $_)}
$privateRoots=@($privateRoots)
$programRoots=@($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object {$_}
$scanRoots=@($programRoots)+$privateRoots+@($env:ProgramData,"$env:USERPROFILE\AppData\LocalLow",$env:TEMP,[Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))
$findings=[Collections.Generic.List[object]]::new()
$blocked=@{};$incomplete=$false;$snapshot=$null
Read-Section '安装和运行状态' {Read-Installation}
Read-Section '文件及软件键' {Read-Files}
Read-Section 'COM、TIP 与扩展' {Read-Components}
Read-Section '语言与热键' {Read-Settings}
$findings | Format-List Owner,Kind,Path,Reason | Out-Host
if($Clean){
 if($admin){Write-Warning '请关闭管理员窗口，改用本人普通权限执行清理。当前仅扫描。'}
 elseif(Test-Blocked $Ime){Write-Warning '检测到安装、运行、组件占用线索，扫描不完整或没有安全处置规则。仅报告。'}
 else{
  $targets=@(Get-Targets $Ime)
  if(!$targets.Count){Write-Host '未发现符合精确规则的可处理项目。'}
  foreach($item in $targets){
   $item | Format-List * | Out-Host
   if(!$PSCmdlet.ShouldProcess($item.Path,$item.Kind)){continue}
   if((Read-Host "确认已官方卸载、重启且不再使用，输入 $Ime 确认归属") -cne $Ime){continue}
   if((Read-Host '可能涉及个人词库或配置，已另行备份且同意处理请输入 YES') -cne 'YES'){continue}
   try{
    Read-Installation
    Read-Files
    Read-Components
    $result=Invoke-Target $item
   }catch{$result="跳过或失败：$($_.Exception.Message)"}
   Add-Finding $Ime $item.Kind $item.Path $result
   Write-Host $result
  }
 }
}else{Write-Host '仅扫描，未清理任何项目。'}
Save-Log
