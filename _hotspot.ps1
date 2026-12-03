try {
  [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime] | Out-Null
  $profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
  if($profile){
    $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
    Write-Output ("  当前热点状态: {0}" -f $mgr.TetheringOperationalState)
    Write-Output ("  可连接设备数上限: {0}" -f $mgr.MaxClientCount)
  } else {
    Write-Output "  无法获取网络配置文件"
  }
} catch {
  Write-Output ("  API 调用失败: {0}" -f $_.Exception.Message)
}