# MyAppNet

MyAppNet 可将指定应用的网络连接转发到本机 SOCKS5 代理。

![MyAppNet 深色模式运行截图](assets/screenshot.png)

## 使用

1. 从 [Releases](https://github.com/super1207/myappnetc/releases/latest) 下载 Windows x64 压缩包并解压。
2. 运行 `myappnet.exe`，在 Windows 提示时允许管理员权限。
3. 确认本机 SOCKS5 代理已启动。默认地址为 `127.0.0.1:7890`。
4. 在“应用程序”中填写 exe 文件名或完整路径，每行一个。
5. 可选：在“目标域名”中每行填写一个域名；`*.example.com` 匹配其子域名。留空表示不按域名筛选。
6. 保存配置并启动代理。

代理运行时更改设置后，停止并重新启动代理以应用更改。
