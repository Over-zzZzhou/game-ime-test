<#
.SYNOPSIS
Windows 输入法卸载残留检查。直接运行打开中文菜单。
.DESCRIPTION
先用官方程序卸载并按要求重启。普通用户仅可隔离指定个人目录、备份后删除独立软件叶键。
管理员只扫描。不能确认安装、运行、引用或配置状态时禁止处置。清风、手心只报告。
隔离不会释放磁盘空间。备份仅供人工核对恢复。不会重置语言、快捷键或结束进程。
下载文件被阻止时，先检查来源和脚本，再执行 Unblock-File -LiteralPath ".\cleanup.ps1"。
.PARAMETER Scan
不进入菜单，扫描全部或指定产品。
.PARAMETER Ime
青简、清风、小狼毫、微信、搜狗、百度、手心、讯飞、水杉。
.PARAMETER Clean
仅用于指定产品。先用 -WhatIf 预览，实际操作需交互确认。
.PARAMETER Baseline
先前导出的 JSON。仅对比当前用户输入配置。旧版日志可能缺少读取状态。
.PARAMETER LogPath
新的本地绝对路径，.json 或 .txt。显式指定时即使 WhatIf 也写报告。分享前检查路径、用户名和启动参数。
.EXAMPLE
.\cleanup.ps1 -Scan -Verbose
.EXAMPLE
.\cleanup.ps1 -Ime 搜狗 -Clean -WhatIf
.EXAMPLE
.\cleanup.ps1 -Baseline "$HOME\ime-before.json" -LogPath "$HOME\ime-after.json"
#>
#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param(
 [ValidateSet('青简','清风','小狼毫','微信','搜狗','百度','手心','讯飞','水杉')]
 [string]$Ime,
 [switch]$Scan,
 [switch]$Clean,
 [string]$LogPath,
 [string]$Baseline
)
$ErrorActionPreference='Stop'
$script:selected=$Ime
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
$names='青简','清风','小狼毫','微信输入法','搜狗拼音','百度输入法','手心输入法','讯飞输入法','水杉输入法'
$products=@($rules.Keys)
$folders+='wetype_update'
$pattern=($rules.Values -join '|')+'|biz_notify\.exe'
$details=$PSBoundParameters.ContainsKey('Verbose')
$menu=!($Scan -or $selected -or $Clean -or $Baseline -or $LogPath -or $WhatIfPreference)
$caller=$PSCmdlet
function Reset-Report{
 $script:findings=[Collections.Generic.List[object]]::new()
 $script:index=@{}
 $script:blocked=@{}
 $script:incomplete=$false
 $script:snapshot=$null
 $script:time=Get-Date -Format o
}
function Convert-Location([string]$PathName){
 $PathName=$PathName -replace '^HKEY_LOCAL_MACHINE\\','HKLM:\' -replace '^HKEY_CURRENT_USER\\','HKCU:\'
 return $PathName.TrimEnd('\')
}
function Add-Finding($OwnerName,$Kind,$Location,$Reason,$Stats=$null){
 $location=Convert-Location $Location
 $key="$OwnerName|$location"
 if($Kind -match 'TIP|TSF'){
  # 只折叠同一根下相同描述的 TIP 摘要。COM 始终按实际视图保留。
  $key=($key -replace '\\WOW6432Node\\Microsoft\\CTF\\','\Microsoft\CTF\')+"|$Reason"
 }
 if($OwnerName -eq '系统'){$key+="|$Kind|$Reason"}
 if($index.ContainsKey($key)){
  $r=$index[$key]
  if($location -notin $r.Sources){$r.Sources+=@($location)}
  if($Kind -notin $r.Kinds){$r.Kinds+=@($Kind)}
  if($Reason -notin $r.Evidence){$r.Evidence+=@($Reason)}
  return
 }
 $r=[pscustomobject]@{Owner=$OwnerName;Kind=$Kind;Path=$location;Reason=$Reason;Sources=@($location);Kinds=@($Kind);Evidence=@($Reason);Size=$Stats;Category='归属待核实'}
 $index[$key]=$r
 $findings.Add($r)
}
function Find-Product($Kind,[string]$Location,[string]$Info,[bool]$Active=$false){
 $value="$Location $Info"
 if($value -notmatch $pattern){return}
 foreach($product in $rules.Keys){
  if($value -match $rules[$product]){
   if($Active){$blocked[$product]=$true}
   if(!$selected -or $selected -eq $product){Add-Finding $product $Kind $Location "仅线索，匹配 $($Matches[0])。$Info"}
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
function Read-Startup($Key,$Name){
 $value=[string]$Key.GetValue($Name)
 $kind='启动项'
 if($value -notmatch $pattern -and $Name -notmatch $pattern){return}
 if($value -match '^\s*(?:"([A-Za-z]:\\[^"]+\.exe)"|([A-Za-z]:\\[^\s"]+\.exe))(?:\s|$)'){
  $exe=$Matches[1]+$Matches[2]
  $parent=Split-Path -Parent $exe
  if((Test-LocalPath $exe) -and (Test-Path -LiteralPath $parent) -and (Test-PlainDirectory $parent)){
   $leaf=Split-Path -Leaf $exe
   if(!(Get-ChildItem -LiteralPath $parent -Force -ErrorAction Stop | Where-Object Name -eq $leaf)){
    $kind='已确认失效引用'
   }
  }
 }
 Find-Product $kind "$($Key.Name) → $Name" $value ($kind -eq '启动项')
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
    foreach($n in $key.GetValueNames()){Read-Startup $key $n}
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
# 只检查引用目标，绝不执行 COM 命令。保留每个注册位置，不要求双视图齐全。
function Resolve-Server($Entry){
 $raw=[Environment]::ExpandEnvironmentVariables($Entry.Command).Trim()
 $pathName=''
 if($Entry.Type -eq 'InprocServer32'){
  if($raw -match '^"([^"]+\.dll)"$' -or $raw -match '^([^"]+\.dll)$'){$pathName=$Matches[1]}
 }elseif($Entry.Type -eq 'LocalServer32'){
  if($raw -match '^"([^"]+\.exe)"(?:\s.*)?$' -or $raw -match '^([^"]+?\.exe)(?:\s.*)?$'){$pathName=$Matches[1]}
 }
 $state='路径无法核实'
 try{
  if($pathName -and (Test-LocalPath $pathName)){
   $pathName=[IO.Path]::GetFullPath($pathName)
   if($Entry.View -eq 32 -and [Environment]::Is64BitProcess -and $Entry.Type -eq 'InprocServer32'){
    $prefix=[Environment]::SystemDirectory+'\'
    if($pathName.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){
     $pathName=Join-Path ([Environment]::GetFolderPath('SystemX86')) $pathName.Substring($prefix.Length)
    }
   }
   $state=if(Test-Path -LiteralPath $pathName -PathType Leaf -ErrorAction Stop){'文件存在'}else{'未找到文件'}
  }
 }catch{$state="读取失败：$($_.Exception.Message)"}
 [pscustomobject]@{Key=$Entry.Key;View=$Entry.View;Type=$Entry.Type;Path=$pathName;Status=$state}
}
function Test-CurrentTip($Tip,$ClassId){
 if(!$registered.ContainsKey($ClassId)){Set-Limit $Tip '当前 TIP 未找到 COM 服务注册，不能据此断定卸载';return}
 foreach($entry in $registered[$ClassId]){
  $target=Resolve-Server $entry
  $reason="$Tip  $($target.View) 位 $($target.Type)  $($target.Status)  $($target.Path)"
  Find-Product '当前用户引用' $Tip "$($entry.Command) $($entry.Label)" $true
  if($target.Status -ne '文件存在'){Set-Limit $entry.Key $reason;continue}
  $kind=if($target.Path -eq ([IO.Path]::Combine([Environment]::SystemDirectory,'InputMethod\CHS\ChsIME.exe'))){'系统输入组件'}else{'当前 TIP 组件'}
  Add-Finding '系统' $kind $entry.Key $reason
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
     $view=if($root -like '*WOW6432Node' -or ![Environment]::Is64BitOperatingSystem){32}else{64}
     $entry=[pscustomobject]@{Key=$server.Name;View=$view;Type=$sub;Command=$pathName;Label=$cls.GetValue('')}
     if(!$registered.ContainsKey($id)){$registered[$id]=@()}
     $registered[$id]+=$entry
     if($info -match $pattern){
      $servers[$id]="$($servers[$id]) $info"
      $target=Resolve-Server $entry
      Find-Product 'COM（只读）' $server.Name "$info  $view 位 $sub  $($target.Status) $($target.Path)" $true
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
function Format-Bytes([long]$N){
 foreach($u in 'GiB','MiB','KiB'){
  $scale=@{GiB=1GB;MiB=1MB;KiB=1KB}[$u]
  if($N -ge $scale){return ('{0:N2} {1}' -f ($N/$scale),$u)}
 }
 return "$N B"
}
function Measure-Tree($Node,$OwnerName,[switch]$Backup){
 $s=[ordered]@{Type='目录';Files=0;Bytes=0L;Errors=0;Skipped=0;Logical=''}
 $todo=[Collections.Stack]::new()
 $todo.Push($Node)
 $watch=[Diagnostics.Stopwatch]::StartNew()
 while($todo.Count){
  $f=$todo.Pop()
  try{
   if(!$Backup -and $f.Name -match '\.ime-backup-(?:\d{8}-\d{6}-)?[0-9a-f]{32}$'){continue}
   if($f.Attributes -band [IO.FileAttributes]::ReparsePoint){
    if($f -eq $Node){$s.Type='重解析点'}
    $s.Skipped++;continue
   }
   if($f.PSIsContainer){
    foreach($child in Get-ChildItem -Force -LiteralPath $f.FullName -ErrorAction Stop){$todo.Push($child)}
   }elseif($f -is [IO.FileInfo]){
    if($f -eq $Node){$s.Type='普通文件'}
    $s.Bytes+=$f.Length;$s.Files++
    if(!$Backup -and $OwnerName -and $f.Extension -in '.exe','.dll'){
     $blocked[$OwnerName]=$true
     Add-Finding $OwnerName '目录内组件' $f.FullName '含可执行组件，保守拦截。体积计入父目录'
    }
   }else{$s.Skipped++;$s.Type='特殊对象'}
  }catch{$s.Errors++;if(!$Backup){Add-Finding '系统' '读取失败' $f.FullName $_.Exception.Message}}
  if($watch.ElapsedMilliseconds -gt 1500){Write-Host "统计中 $($Node.FullName)  $($s.Files) 个文件";$watch.Restart()}
 }
 $s.Logical=Format-Bytes $s.Bytes
 if($s.Errors -or $s.Skipped){
  if(!$Backup){$script:incomplete=$true}
  $s.Logical=if($s.Files){"已读 $($s.Logical)，不完整"}else{'未知（未完整读取）'}
  if(!$Backup){Add-Finding '系统' '扫描受限' $Node.FullName "读取失败 $($s.Errors)，跳过 $($s.Skipped)"}
 }
 return [pscustomobject]$s
}
function Read-Files{
 foreach($root in $roots){
  foreach($part in $folders){
   if(Test-Path -LiteralPath "$root\$part"){Find-Product '软件注册表' "$root\$part" ''}
  }
  foreach($item in Get-Children $root){Find-Product '软件注册表一级项' $item.Name ''}
 }
 $covered=@()
 foreach($base in ($scanRoots | Where-Object {$_} | Sort-Object -Unique | Sort-Object Length)){
  if(!(Test-LocalPath $base)){throw "非本地目录 $base"}
  if(!(Test-Path -LiteralPath $base)){continue}
  if(!(Test-PlainDirectory $base)){throw "跳过重解析路径 $base"}
  $kind=if($base -in $programRoots){'安装目录'}elseif($base -eq $env:ProgramData){'公共数据目录'}elseif($base -eq $env:TEMP){'临时文件及目录'}elseif($base -match 'Startup$'){'启动项'}else{'用户数据目录'}
  $items=@(Get-Children $base)
  foreach($vendor in 'Tencent','Baidu','Sogou','iFly Info Tek'){
   $parent=Join-Path $base $vendor
   if((Test-Path -LiteralPath $parent) -and (Test-PlainDirectory $parent)){
    foreach($part in $folders){
     if($part.StartsWith("$vendor\")){
      $p=Join-Path $base $part
      if(Test-Path -LiteralPath $p){$items+=Get-Item -LiteralPath $p -Force}
     }
    }
   }
  }
  foreach($item in $items){
   $p=$item.FullName
   if($item.Name -match '\.ime-backup-(?:\d{8}-\d{6}-)?[0-9a-f]{32}$' -or $item.Name -notmatch $pattern){continue}
   $nested=$false
   foreach($prefix in $covered){if($p.StartsWith("$prefix\",[StringComparison]::OrdinalIgnoreCase)){$nested=$true;break}}
   if($nested -or $p -in $covered){continue}
   $sample=$base -eq $env:TEMP -and $item.Name -match '^(palminput-dict-.+|PalmInput-uninstall-diagnostics|windinput_uninst_.+\.exe|WindInput-(un)?install\.log)$'
   $known=($item.Name -in $folders -and $item.Name -ne 'iFly Info Tek') -or $sample
   if(!$known){
    Add-Finding '待核实' $kind $p '仅名称相似或公共目录，不统计、不处理'
    if($item.Name -match '^(Qingjian|Weasel|PalmInput|WeType|SogouPY|iFlyIME|WindInput|MetasequoiaIme).*\.exe$'){Find-Product '程序线索' $p '' $true}
    continue
   }
   foreach($product in $products){
    if($item.Name -notmatch $rules[$product] -or ($selected -and $selected -ne $product)){continue}
    $covered+=$p
    $stats=Measure-Tree $item $(if(!$sample){$product})
    Add-Finding $product $kind $p '产品目录名或限定临时文件规则命中，仅为线索' $stats
    break
   }
  }
 }
}
function Read-Source($PathName){
 $result=[ordered]@{Status='不存在';Values=@{};Error=''}
 try{
  if(Test-Path -LiteralPath $PathName){
   $result.Status='空'
   $keys=@(Get-Item -LiteralPath $PathName)+@(Get-ChildItem -LiteralPath $PathName -Recurse)
   foreach($key in $keys){
    foreach($n in $key.GetValueNames()){
     $v=$key.GetValue($n)
     if($v -is [byte[]]){$v=[BitConverter]::ToString($v)}
     $result.Values["$($key.Name) → $n"]=[string]($v -join ', ')
     $result.Status='已读取'
    }
   }
  }
 }catch{$result.Status='读取失败';$result.Error=$_.Exception.Message}
 return [pscustomobject]$result
}
function Set-Limit($Name,$Message){
 $script:incomplete=$true
 Add-Finding '系统' '扫描受限' $Name $Message
}
$tipPattern='^[0-9a-f]{4}:(?:[0-9a-f]{8}|(?:\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}){2})\z'
function Test-TipList($List){
 if($List -isnot [array] -or !$List.Count){return $false}
 foreach($v in $List){if($v -isnot [string] -or $v -notmatch $tipPattern){return $false}}
 return $true
}
function Invoke-LegacyQuery([ValidateSet('Tips','Default')]$Field){
 if(![Environment]::Is64BitProcess){throw '需要 64 位 PowerShell'}
 $exe=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
 # 固定只读命令，无用户输入。子进程不读取配置文件，不变更执行策略。
 $code=@'
$ErrorActionPreference='Stop'
$WarningPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
if(![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){exit 2}
Import-Module (Join-Path $PSHOME 'Modules\International\International.psd1')
'@
 if($Field -eq 'Tips'){
  $code+=[Environment]::NewLine+'$value=@(Get-WinUserLanguageList | ForEach-Object {$_.InputMethodTips} | Where-Object {$_})'
 }else{
  $code+=[Environment]::NewLine+@'
$o=Get-WinDefaultInputMethodOverride
if($null -eq $o){$value=''}elseif($o -is [string]){$value=$o}elseif($o.InputMethodTip){$value=[string]$o.InputMethodTip}else{exit 3}
'@
 }
 $code+=[Environment]::NewLine+'[Console]::WriteLine((ConvertTo-Json -Compress -InputObject @{Value=$value;Version=51}))'
 $proc=[Diagnostics.Process]::new()
 try{
  $start=$proc.StartInfo
  $start.FileName=$exe
  $start.Arguments='-NoLogo -NoProfile -NonInteractive -Command "'+$code+'"'
  $start.UseShellExecute=$false
  $start.CreateNoWindow=$true
  $start.RedirectStandardOutput=$true
  $start.RedirectStandardError=$true
  if(!$proc.Start()){throw '无法启动备用查询'}
  $output=$proc.StandardOutput.ReadToEndAsync()
  $errors=$proc.StandardError.ReadToEndAsync()
  if(!$proc.WaitForExit(10000)){$proc.Kill();throw '备用查询超时'}
  if(!$output.Wait(1000) -or !$errors.Wait(1000)){throw '备用输出超时'}
  if($proc.ExitCode -ne 0 -or $errors.Result.Trim()){throw "备用查询异常，退出码 $($proc.ExitCode)"}
  return $output.Result
 }finally{$proc.Dispose()}
}
function Get-LegacyValue($Field){
 $json=Invoke-LegacyQuery $Field
 if($json -isnot [string] -or $json.Trim() -notmatch '^\{' -or $json.Length -gt 65536){throw '备用输出无效'}
 $result=ConvertFrom-Json -InputObject $json -ErrorAction Stop
 if($result.Version -isnot [long] -and $result.Version -isnot [int]){throw '备用版本标记无效'}
 if($result.Version -ne 51){throw '备用版本不符'}
 if($Field -eq 'Tips'){
  if(!(Test-TipList $result.Value)){throw '备用键盘列表无效'}
 }elseif($result.Value -isnot [string] -or ($result.Value -and $result.Value -notmatch $tipPattern)){throw '备用默认覆盖无效'}
 return $result
}
function Read-International($s){
 $s.TipSource=$s.DefaultSource="PowerShell $($PSVersionTable.PSVersion)"
 try{
  $s.Tips=@(Get-WinUserLanguageList -ErrorAction Stop | ForEach-Object {$_.InputMethodTips} | Where-Object {$_})
  if(!(Test-TipList $s.Tips)){throw '原生键盘列表为空或格式异常'}
  $s.TipStatus='已读取'
 }catch{
  $s.NativeTipError=$_.Exception.Message
  $s.Tips=@();$s.TipStatus='读取失败'
  if($PSVersionTable.PSVersion.Major -ge 7){
   try{
    $s.Tips=(Get-LegacyValue Tips).Value
    $s.TipSource='Windows PowerShell 5.1 备用';$s.TipStatus='已读取'
   }catch{Set-Limit '备用键盘查询' $_.Exception.Message}
  }
  if($s.TipStatus -ne '已读取'){Set-Limit 'Get-WinUserLanguageList' $s.NativeTipError}
 }
 try{
  $override=Get-WinDefaultInputMethodOverride -ErrorAction Stop
  if($override -is [string]){$s.Default=$override}
  elseif($null -ne $override){
   if(!$override.InputMethodTip){throw '无法识别默认覆盖对象'}
   $s.Default=[string]$override.InputMethodTip
  }
  if($s.Default -and $s.Default -notmatch $tipPattern){throw '默认覆盖格式异常'}
  if(!$s.Default -and $s.RegistryDefault){throw '默认覆盖返回空，注册表有值'}
 }catch{
  $s.NativeDefaultError=$_.Exception.Message
  $s.Default='';$s.DefaultStatus='读取失败'
  if($PSVersionTable.PSVersion.Major -ge 7){
   try{
    $s.Default=(Get-LegacyValue Default).Value
    $s.DefaultSource='Windows PowerShell 5.1 备用';$s.DefaultStatus='空'
   }catch{Set-Limit '备用默认覆盖查询' $_.Exception.Message}
  }
  if($s.DefaultStatus -eq '读取失败'){Set-Limit 'Get-WinDefaultInputMethodOverride' $s.NativeDefaultError}
 }
 if($s.Default){$s.DefaultStatus='已读取'}
 if($s.Contains('RegistryDefault') -and $s.DefaultStatus -ne '读取失败' -and $s.Default -ne $s.RegistryDefault){
  $s.DefaultStatus='来源冲突';Set-Limit '默认覆盖' "命令与 User Profile 不一致：$($s.RegistryDefault)"
 }
 if($s.TipSource -like '*备用' -and !$s.Candidates.Count){Set-Limit '备用键盘查询' '缺少 User Profile 候选，无法交叉验证'}
 if($s.DefaultSource -like '*备用' -and $s.Default -and !$s.Contains('RegistryDefault') -and $s.Default -notin $s.Tips){
  Set-Limit '备用默认覆盖查询' '缺少可核对的当前键盘或默认值'
 }
}
function Read-Settings{
 $script:snapshot=[ordered]@{Tips=@();Default='';Keys=@{};Sources=@{};TipStatus='空';DefaultStatus='空';KeyStatus='不存在';Candidates=@()}
 $s=$snapshot
 $user='HKCU:\Control Panel\International\User Profile'
 $hot='HKCU:\Control Panel\Input Method\Hot Keys','HKCU:\Keyboard Layout\Toggle','HKCU:\Software\Microsoft\CTF\HotKeys','HKCU:\Software\Microsoft\CTF\PreservedKey'
 $paths=@($user,'HKCU:\Software\Microsoft\CTF\SortOrder','HKCU:\Software\Microsoft\CTF\TIP','HKCU:\Keyboard Layout\Preload','HKCU:\Keyboard Layout\Substitutes')+$hot
 foreach($pathName in $paths){
  $src=Read-Source $pathName
  $s.Sources[$pathName]=$src
  if($src.Error){Set-Limit $pathName $src.Error}
  if($pathName -in $hot){
   foreach($k in $src.Values.Keys){$s.Keys[$k]=$src.Values[$k]}
   if($src.Error){$s.KeyStatus='读取失败'}
   elseif($s.KeyStatus -ne '读取失败' -and $src.Status -ne '不存在'){
    $s.KeyStatus=if($s.Keys.Count){'已读取'}else{'空'}
   }
  }
 }
 $values=$s.Sources[$user].Values
 foreach($k in $values.Keys){
  if($k -match ' → ([0-9a-f]{4}:(?:[0-9a-f]{8}|\{[0-9a-f-]{36}\}\{[0-9a-f-]{36}\}))$'){$s.Candidates+=$Matches[1]}
  if($k -match ' → InputMethodOverride$'){
   $s.RegistryDefault=$values[$k]
  }
 }
 Read-International $s
 if($s.TipStatus -eq '已读取' -and !$s.Candidates.Count -and $s.Sources[$user].Status -eq '已读取'){
  Add-Finding '系统' '备用查询' $user '未发现可交叉核对的键盘标识'
 }
 if($s.Candidates.Count -and $s.TipStatus -ne '读取失败' -and
   ((@($s.Candidates | Where-Object {$_ -notin $s.Tips})).Count -or (@($s.Tips | Where-Object {$_ -notin $s.Candidates})).Count)){
  $s.TipStatus='来源冲突';Set-Limit '键盘列表' 'User Profile 候选与命令不同，可能包含历史记录'
 }
 if($s.RegistryDefault){Add-Finding '系统' '默认覆盖备用值' $user $s.RegistryDefault}
 if($s.Default -and $s.Tips.Count -and $s.Default -notin $s.Tips){
  Set-Limit '默认覆盖' '未出现在命令返回的键盘列表，请在高级键盘设置核实'
 }
 foreach($tip in @($s.Tips)+@($s.Default)){
  if(!$tip){continue}
  if($tip -match '^[0-9a-f]{4}:(\{[0-9a-f-]{36}\})(\{[0-9a-f-]{36}\})$'){
   $cls=$Matches[1];$langId=$Matches[2]
   if($fullScan){Test-CurrentTip $tip $cls}
  }elseif($tip -match '^[0-9a-f]{4}:([0-9a-f]{8})$'){
   $layout="HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layouts\$($Matches[1])"
   if(!(Test-Path -LiteralPath $layout)){Set-Limit $tip '未找到布局键，请结合替代布局人工核实'}
   else{Add-Finding '系统' '键盘布局' $layout $tip}
  }else{Set-Limit $tip '键盘标识格式待核实'}
 }
}
function Compare-Settings($File){
 if(!(Test-LocalPath $File)){throw '请选择本地绝对路径'}
 if(!(Test-Path -LiteralPath $File -PathType Leaf)){throw '基线文件不存在'}
 $old=(Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json).Settings
 if(!$old -or $null -eq $old.Tips -or $null -eq $old.Keys -or $null -eq $old.Default){throw '基线缺少必要设置，无法比较'}
 $s=$snapshot
 if(!$old.TipStatus){Add-Finding '系统' '基线比较' '旧日志' '缺少来源状态，仅比较已记录值'}
 if($s.TipStatus -ne '已读取' -or !$old.Tips.Count -or ($old.TipStatus -and $old.TipStatus -ne '已读取')){
  Add-Finding '系统' '基线比较' '键盘列表' '读数不足，无法判定增减'
 }else{
  foreach($v in $old.Tips){if($v -notin $s.Tips){Add-Finding '系统' '基线比较' '键盘消失' $v}}
  foreach($v in $s.Tips){if($v -notin $old.Tips){Add-Finding '系统' '基线比较' '新增键盘' $v}}
 }
 if($s.DefaultStatus -notin '已读取','空' -or ($old.DefaultStatus -and $old.DefaultStatus -notin '已读取','空')){
  Add-Finding '系统' '基线比较' '默认覆盖' '读取不可靠，无法比较'
 }elseif($old.Default -ne $s.Default){Add-Finding '系统' '基线比较' '默认覆盖变化' "$($old.Default) → $($s.Default)"}
 if('读取失败' -in @($s.KeyStatus,$old.KeyStatus)){Add-Finding '系统' '基线比较' '热键' '读取失败，跳过比较';return}
 $prior=@{}
 foreach($prop in $old.Keys.PSObject.Properties){$prior[$prop.Name]=$prop.Value}
 foreach($n in (@($prior.Keys)+@($s.Keys.Keys) | Sort-Object -Unique)){
  $change=if(!$prior.ContainsKey($n)){'新增'}elseif(!$s.Keys.ContainsKey($n)){'消失'}elseif($prior[$n] -cne $s.Keys[$n]){'变化'}else{continue}
  Add-Finding '系统' '基线比较' "热键$change $n" "$($prior[$n]) → $($s.Keys[$n])"
 }
}
function Get-State($Product){
 $kinds=@($findings | Where-Object Owner -eq $Product | ForEach-Object {$_.Kinds})
 if('卸载记录' -in $kinds -or '进程' -in $kinds){return '正常安装'}
 if('TSF（只读）' -in $kinds -or 'COM（只读）' -in $kinds -or '当前用户引用' -in $kinds){return '已注册或正在使用'}
 if($blocked[$Product]){return '归属待核实'}
 if($kinds.Count -eq 1 -and $kinds[0] -eq '已确认失效引用'){return '已确认失效引用'}
 if($kinds.Count){return '疑似卸载残留'}
 if($incomplete){return '扫描不完整'}
 return '无匹配线索'
}
function Start-Check([bool]$Full=$true){
 Reset-Report
 $script:registered=@{}
 $script:fullScan=$Full
 $script:scope=$selected
 if($Full){
  Write-Host '正在检查安装记录、进程、服务及计划任务…'
  Read-Section '安装和运行状态' {Read-Installation}
  Write-Host '正在检查目录及注册…'
  Read-Section '文件及软件键' {Read-Files}
  Read-Section 'COM、TIP 与扩展' {Read-Components}
 }
 Read-Section '语言与热键' {Read-Settings}
 if($Baseline){try{
  Compare-Settings $Baseline
  if(!($findings | Where-Object Kind -eq '基线比较')){Add-Finding '系统' '基线比较' '已比较' '可比配置未发现变化'}
 }catch{Add-Finding '系统' '基线比较' '无法读取基线' $_.Exception.Message}}
 $script:states=@{}
 foreach($product in $products){if($Full -and (!$selected -or $selected -eq $product)){$states[$product]=Get-State $product}}
 foreach($row in $findings){
  if($row.Kind -in '读取失败','扫描受限'){$row.Category='扫描不完整'}
  elseif($row.Kind -in '键盘布局','系统输入组件'){$row.Category='Windows 系统组件'}
  elseif($row.Owner -eq '系统'){$row.Category='系统配置'}
  elseif($states.ContainsKey($row.Owner)){$row.Category=$states[$row.Owner]}
  if($row.Kind -eq '已确认失效引用'){$row.Category=$row.Kind}
 }
}
function Get-Summary{
 '========== 输入法检查结果 =========='
 foreach($product in $products){
  if(!$states.ContainsKey($product)){continue}
  $rows=@($findings | Where-Object Owner -eq $product)
  $parts=@($rows | Where-Object Kind -ne '目录内组件' | Group-Object Kind | ForEach-Object {"$($_.Name) $($_.Count)"})
  $guard=if($blocked[$product] -or !$allow.ContainsKey($product) -or $incomplete -or $admin){'（仅报告）'}else{''}
  "[$($states[$product])] $product$guard  $($parts -join '，')"
  if($states[$product] -eq '疑似卸载残留'){
   foreach($r in $rows){if($r.Size){"  $($r.Path)  $($r.Size.Files) 个文件，逻辑大小 $($r.Size.Logical)"}}
  }
 }
 $unknown=@($findings | Where-Object Owner -eq '待核实').Count
 if($unknown){"[归属待核实] $unknown 项，含未识别 TIP，不据此判定失效"}
 "[当前键盘 / $($snapshot.TipStatus) / $($snapshot.TipSource)] $($snapshot.Tips -join '，')"
 "[默认覆盖 / $($snapshot.DefaultStatus) / $($snapshot.DefaultSource)] $($snapshot.Default)"
 "[快捷键 / $($snapshot.KeyStatus)] 请在高级键盘设置核实 Ctrl+Space"
 if($snapshot.RegistryDefault){"[User Profile 默认覆盖线索] $($snapshot.RegistryDefault)"}
 if($snapshot.Candidates){"[User Profile 候选，仅供核对] $($snapshot.Candidates -join '，')"}
 foreach($k in $snapshot.Sources.Keys){"  $k  $($snapshot.Sources[$k].Status)"}
 foreach($r in $findings){
  if($r.Kind -in '读取失败','扫描受限','基线比较','处理结果','已确认失效引用'){"[$($r.Kind)] $($r.Path)  $($r.Reason)"}
 }
 if($incomplete){'扫描不完整，本次禁止清理。'}
 if($fullScan){'未发现安装记录不能证明已经卸载。仅报告项请使用菜单 P 查看原始路径及依据。'}
}
function Show-Report{
 Get-Summary | Out-Host
 if($details){$findings | Format-List * | Out-Host;$snapshot | ConvertTo-Json -Depth 8 | Out-Host}
}
function Test-Blocked($Product){
 return ($admin -or !$Product -or $incomplete -or $blocked[$Product] -or !$allow.ContainsKey($Product))
}
function Invoke-Target($Item){
 # 在确认后再次从固定根目录生成目标，拒绝外部输入的路径。
 if($WhatIfPreference){throw "预览模式禁止变更"}
 if(Test-Blocked $selected){throw '安装、占用或扫描状态不允许清理'}
 $exact=@(Get-Targets $selected | Where-Object {$_.Kind -eq $Item.Kind -and $_.Path -eq $Item.Path -and $_.Owner -eq $Item.Owner})
 if($exact.Count -ne 1){throw '目标已变化或不属于所选产品'}
 $target=$exact[0].Path
 $suffix=(Get-Date -Format yyyyMMdd-HHmmss)+'-'+[guid]::NewGuid().ToString('N')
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
function Save-Report($File){
 if(!(Test-LocalPath $File) -or $File -notmatch '\.(json|txt)$'){throw '请选择本地磁盘的 .json 或 .txt 绝对路径'}
 $report=[ordered]@{Time=$time;Ime=$scope;Full=$fullScan;Admin=$admin;Incomplete=$incomplete;States=$states;Settings=$snapshot;Results=$findings.ToArray()}
 $text=if($File -match '\.txt$'){
  "$time`r`n"+((Get-Summary) -join [Environment]::NewLine)+[Environment]::NewLine+($report | ConvertTo-Json -Depth 12)
 }else{$report | ConvertTo-Json -Depth 12}
 $stream=[IO.File]::Open($File,'CreateNew','Write','None')
 try{
  $bytes=[Text.Encoding]::UTF8.GetBytes(([string][char]0xfeff)+$text)
  $stream.Write($bytes,0,$bytes.Length)
 }finally{$stream.Dispose()}
 Write-Host "已保存 $File。分享前请检查用户名、路径和启动参数。"
}
function Show-Backups{
 Write-Host '仅列出符合命名和位置规则的候选。无法证明历史备份来源，不自动恢复、不导入注册表。'
 $count=0
 foreach($base in $privateRoots){
  if(!(Test-PlainDirectory $base)){continue}
  foreach($ownerName in $allow.Keys){
   foreach($part in $allow[$ownerName]){
    $original=Join-Path $base $part
    $parent=Split-Path -Parent $original
    if(!(Test-Path -LiteralPath $parent) -or !(Test-PlainDirectory $parent)){continue}
    foreach($node in Get-Children $parent){
     if(!$node.PSIsContainer -or $node.FullName -notmatch ('^'+[regex]::Escape($original)+'\.ime-backup-(?:\d{8}-\d{6}-)?[a-f0-9]{32}$')){continue}
     $count++
     $stamp=if($node.Name -match 'ime-backup-(\d{8}-\d{6})-'){$Matches[1]}else{'旧版未记录，查阅操作日志'}
     Write-Host "[$ownerName] 目录隔离候选  备份时间 $stamp"
     Write-Host "$original ← $($node.FullName)"
     if(! (Test-PlainDirectory $node.FullName)){Write-Host '特殊对象，禁止恢复';continue}
     $stats=Measure-Tree $node '' -Backup
     Write-Host "$($stats.Files) 个文件，$($stats.Logical)"
     if(Test-Path -LiteralPath $original){Write-Host '同名冲突，停止恢复，不要覆盖'}
     elseif($stats.Errors -or $stats.Skipped){Write-Host '统计不完整，请人工核实'}
     else{
      Write-Host '核对日志和目录内容并关闭程序后，可手工去掉 .ime-backup-编号 后缀。'
      $leaf=Split-Path -Leaf $original
      Write-Host "人工恢复参考：Rename-Item -LiteralPath (Read-Host '输入已核实的备份目录完整路径') -NewName '$leaf' -Confirm"
     }
    }
   }
  }
  foreach($node in Get-Children $base){
   if($node.Name -notmatch '^ime-backup-(?:\d{8}-\d{6}-)?[a-f0-9]{32}\.reg$' -or $node.PSIsContainer -or ($node.Attributes -band [IO.FileAttributes]::ReparsePoint)){continue}
   $count++
   Write-Host "[注册表候选] $($node.FullName)  创建 $($node.CreationTime)  1 文件 $(Format-Bytes $node.Length)"
   if($node.Length -gt 8MB){Write-Host '过大，无法验证';continue}
   $headers=@([IO.File]::ReadAllLines($node.FullName) | Where-Object {$_ -match '^\s*\['})
   $matched=$false
   foreach($ownerName in $allow.Keys){
    foreach($part in $allow[$ownerName]){
     if($headers.Count -eq 1 -and $headers[0] -eq "[HKEY_CURRENT_USER\Software\$part]"){
      $matched=$true
      Write-Host "推测 $ownerName  $($headers[0])"
      if(Test-Path -LiteralPath "HKCU:\Software\$part"){Write-Host '同名冲突，禁止覆盖'}
      else{Write-Host '仅可人工核验原日志与全部键值后，在注册表编辑器手动重建该叶键。请勿直接导入未知文件。'}
     }
    }
   }
   if(!$matched){Write-Host '键不在允许范围或格式异常，禁止恢复'}
  }
 }
 if(!$count){Write-Host '未发现符合规则的备份候选。'}
}
function Select-Product{
 # 首次选择前只探测卸载记录和进程，不覆盖上一份报告。
 $active=@{}
 try{
  foreach($proc in Get-Process){
   foreach($product in $products){if($proc.ProcessName -match $rules[$product]){$active[$product]='发现运行进程'}}
  }
  foreach($root in $roots){
   foreach($key in Get-Children "$root\Microsoft\Windows\CurrentVersion\Uninstall"){
    $label=$key.GetValue('DisplayName')
    foreach($product in $products){if(!$active[$product] -and $label -match $rules[$product]){$active[$product]='发现安装记录'}}
   }
  }
 }catch{Write-Host "快速检查受限，正式扫描时复核：$($_.Exception.Message)"}
 for($i=0;$i -lt $products.Count;$i++){
  $p=$products[$i]
  $hint=if($active[$p]){$active[$p]}elseif($states[$p]){"最近检查：$($states[$p])"}else{'尚未检查'}
  Write-Host "[$($i+1)] $($names[$i])  $hint"
 }
 $answer=Read-Host '选择编号（0 或回车返回）'
 if($answer -match '^[1-9]$'){return $products[[int]$answer-1]}
 if($answer -and $answer -ne '0'){Write-Host '编号无效'}
}
function Show-Evidence{
 $list=@($findings | Where-Object {$_.Owner -ne '系统' -and $_.Kind -ne 'TIP 标识（只读）'})
 for($i=0;$i -lt $list.Count;$i++){Write-Host "[$($i+1)] $($list[$i].Kind)  $($list[$i].Path)"}
 $pick=Read-Host '输入编号查看证据，回车返回'
 if($pick -notmatch '^[1-9]\d{0,5}$' -or [int]$pick -gt $list.Count){return}
 $r=$list[[int]$pick-1]
 $r | Format-List * | Out-Host
 $action=Read-Host 'C 复制路径，O 打开所在目录，回车返回'
 if($action -eq 'C'){Set-Clipboard -Value $r.Path}
 if($action -eq 'O'){
  if(!$r.Size -or !(Test-LocalPath $r.Path)){Write-Host '只支持已统计的本地文件或目录';return}
  $parent=Split-Path -Parent $r.Path
  if(Test-PlainDirectory $parent){Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) '..\explorer.exe') -ArgumentList ('"'+$parent+'"')}
 }
}
function Invoke-Cleanup{
 Start-Check
 Show-Report
 if(Test-Blocked $selected){Write-Host '仅报告。管理员、扫描不完整、存在安装/使用线索或产品无处置规则时禁止清理。';return}
 $targets=@(Get-Targets $selected | Where-Object {$index.ContainsKey("$selected|$($_.Path)") -and ($_.Kind -ne '隔离目录' -or $index["$selected|$($_.Path)"].Size.Type -eq '目录')})
 if(!$targets.Count){Write-Host '没有符合条件的目标。';return}
 Write-Host '以下为全部可选目标，其他线索仅报告。隔离保留数据，不会释放空间。'
 for($i=0;$i -lt $targets.Count;$i++){
  $t=$targets[$i]
  $size=$index["$selected|$($t.Path)"].Size.Logical
  if(!$size){$size='注册表叶键，不统计文件大小'}
  Write-Host "[$($i+1)] $selected $($t.Kind) $($t.Path)  $size  $($t.Reason)"
 }
 if($WhatIfPreference){
  foreach($t in $targets){[void]$caller.ShouldProcess($t.Path,$t.Kind)}
  return
 }
 if((Read-Host '已通过官方卸载、完成必要重启并停止使用？输入 YES 继续') -cne 'YES'){return}
 $answer=Read-Host '选择编号（逗号分隔）或 A 全选此产品，回车取消'
 if(!$answer){return}
 if($answer -ne 'A'){
  if($answer -notmatch '^[1-9]\d?(,[1-9]\d?)*$'){throw '选择无效'}
  $numbers=@($answer.Split(',') | Sort-Object -Unique)
  $targets=@(foreach($n in $numbers){if([int]$n -gt $targets.Count){throw '编号越界'};$targets[[int]$n-1]})
 }
 foreach($t in $targets){Write-Host "预览：$selected $($t.Kind) $($t.Path) $($t.Reason)"}
 if((Read-Host "输入 $selected 确认选择，回车取消") -cne $selected){return}
 $history=@()
 foreach($t in $targets){
  $reply=Read-Host "$($t.Path) 可能含词库或个人配置。已另行备份且同意处理请输入 YES，回车跳过，Q 结束"
  if($reply -eq 'Q'){break}
  if($reply -cne 'YES'){continue}
  if(!$caller.ShouldProcess($t.Path,$t.Kind)){continue}
  try{
   Start-Check
   if(!$index.ContainsKey("$selected|$($t.Path)")){throw '复查未命中'}
   $result=Invoke-Target $t
  }catch{$result="失败或跳过：$($_.Exception.Message)"}
  $history+=[pscustomobject]@{Path=$t.Path;Message="$(Get-Date -Format o) $result"}
  Write-Host $result
 }
 Start-Check
 foreach($entry in $history){Add-Finding $selected '处理结果' $entry.Path $entry.Message}
 Show-Report
}
function Export-Interactive([switch]$OnlyJson){
 $ext='json'
 if(!$OnlyJson){
  $choice=Read-Host '1 JSON（可作基线），2 TXT，回车取消'
  if($choice -eq '2'){$ext='txt'}elseif($choice -ne '1'){return}
 }
 $defaultFile=Join-Path $HOME "ime-$(Get-Date -Format yyyyMMdd-HHmmss-fff).$ext"
 $file=Read-Host "输入完整路径，或输入 Y 使用 $defaultFile，回车取消"
 if(!$file){return}
 if($file -eq 'Y'){$file=$defaultFile}
 if($file -notlike "*.$ext"){throw "请选择 .$ext 文件"}
 Save-Report $file
}
function Show-Menu{
 $rights=if($admin){'管理员（仅扫描）'}else{'普通用户'}
 while($true){
  Write-Host @"
========== Windows 输入法卸载残留清理工具 ==========
$rights   Windows $([Environment]::OSVersion.Version)   PowerShell $($PSVersionTable.PSVersion)
默认只读。先官方卸载并重启。回车取消当前选择。
[1] 扫描全部     [2] 选择输入法扫描     [3] 查看 Windows 配置
[4] 清理残留     [5] 查看备份与恢复说明 [6] 保存配置基线
[7] 对比基线     [8] 导出最近报告       [9] 使用与安全
[D] 最近报告明细 [P] 查看证据、复制路径或打开所在目录
[0] 退出
"@
  $choice=Read-Host '请选择'
  if(!$choice -or $choice -eq '0'){return}
  $script:selected='';$script:Baseline=''
  try{
   switch($choice){
    '1' {Start-Check;Show-Report;Write-Host '扫描结束，未清理。'}
    '2' {$script:selected=Select-Product;if($selected){Start-Check;Show-Report;Write-Host '扫描结束，未清理。'}}
    '3' {Start-Check $false;Show-Report;Write-Host '输入 D 可查看各来源原始值。SortOrder、TIP、预加载及替代布局仅供参考，不代表全部启用项。'}
    '4' {$script:selected=Select-Product;if($selected){Invoke-Cleanup;Write-Host 'P 核查路径，8 导出报告。'}}
    '5' {Show-Backups}
    '6' {Start-Check $false;Show-Report;Export-Interactive -OnlyJson}
    '7' {$script:Baseline=Read-Host '输入已有 JSON 基线完整路径（回车取消）';if($Baseline){Start-Check $false;Show-Report}}
    '8' {if($snapshot){Export-Interactive}else{Write-Host '请先扫描或查看配置'}}
    '9' {Write-Host '先用官方卸载程序并完成必要重启。本工具不会终止进程或重置输入习惯。管理员、清风、手心仅报告。普通权限只允许处理指定用户目录及独立叶键。备份请人工核对，隔离不会释放空间。日志可能含私人路径和参数。更多用法见 Get-Help .\cleanup.ps1 -Full'}
    'D' {if($snapshot){$findings | Format-List * | Out-Host;$snapshot | ConvertTo-Json -Depth 8 | Out-Host}else{Write-Host '暂无报告'}}
    'P' {if($snapshot){Show-Evidence}else{Write-Host '暂无报告'}}
    default {Write-Host '无效选项，请重新输入'}
   }
  }catch{Write-Warning $_.Exception.Message}
 }
}
if($env:OS -ne 'Windows_NT'){throw '仅适用于 Windows 10 / 11'}
if([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess){throw '请用 64 位 PowerShell，以同时检查两个注册视图'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if($identity.User.Value -in 'S-1-5-18','S-1-5-19','S-1-5-20'){throw '请使用本人账户运行'}
$admin=([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "管理员：$admin。查看受保护的任务、服务或进程路径可能需要管理员权限。清理仅针对当前用户。"
if($Clean -and !$selected){throw '清理时必须通过 -Ime 指定一款输入法'}
if($LogPath -and (!(Test-LocalPath $LogPath) -or $LogPath -notmatch '\.(json|txt)$' -or (Test-Path -LiteralPath $LogPath))){throw '请指定未使用的本地 .json 或 .txt 绝对路径'}
$pattern=($rules.Values -join '|')+'|biz_notify\.exe'
$roots=@('HKLM:\Software','HKCU:\Software')
if([Environment]::Is64BitOperatingSystem){$roots+=@('HKLM:\Software\WOW6432Node','HKCU:\Software\WOW6432Node')}
$privateRoots=@([Environment]::GetFolderPath('LocalApplicationData'),[Environment]::GetFolderPath('ApplicationData')) | Where-Object {$_ -and (Test-LocalPath $_)}
$privateRoots=@($privateRoots)
$programRoots=@($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object {$_}
$scanRoots=@($programRoots)+$privateRoots+@($env:ProgramData,"$env:USERPROFILE\AppData\LocalLow",$env:TEMP,[Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))
$states=@{}
if($menu){Show-Menu;return}
if($Clean){Invoke-Cleanup}else{Start-Check;Show-Report;Write-Host '扫描结束，未清理。'}
if($LogPath){Save-Report $LogPath}
