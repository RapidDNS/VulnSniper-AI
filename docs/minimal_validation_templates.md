# 最小化验证脚本模板

下面这 3 份模板只适用于**授权环境**。

位置：

- [message-bridge-authorized-template.html](../templates/authorized_validation/message-bridge-authorized-template.html)
- [jwt-header-authorized-template.html](../templates/authorized_validation/jwt-header-authorized-template.html)
- [sign-bridge-authorized-template.html](../templates/authorized_validation/sign-bridge-authorized-template.html)

怎么用：

1. 只替换 `TODO_` 开头的变量。
2. 先用你自己的测试页或授权靶场。
3. 只发安全 canary 数据，不发真实敏感内容。

每份模板都内置了：

- 页面日志区
- 控制台输出
- 最小按钮操作
- 占位变量

建议先本地开一个静态服务：

```bash
python -m http.server 8080
```

然后从浏览器打开对应模板。
