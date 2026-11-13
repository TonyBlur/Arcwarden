# 本地化

Bytewarden 将 Windows 界面文案集中在[英文](../src/Bytewarden/Strings/en-US/App.resw)和[简体中文](../src/Bytewarden/Strings/zh-CN/App.resw)资源中。英文是源文案，也是缺少翻译时的回退语言。语言资源随应用打包。

1. 翻译目标语言文件中的 `<value>`，保留 `<data name="…">` 的资源键。英文源文件中的注释说明了占位符含义。
2. 新增语言时，建立 `src/Bytewarden/Strings/<locale>/App.resw`，目录名使用标准 Windows 语言标签，例如 `ja-JP`。可以先翻译一部分。重新构建后，该语言会以其本名出现在「设置 → 显示语言」。
3. 保留占位符及格式，例如 `{0:N0}` 可以调整位置，但要保留编号和格式。XML 特殊字符要转义，例如将 `&` 写成 `&amp;`。
4. 在仓库根目录运行 `powershell -NoProfile -File scripts/Test-Localization.ps1`，构建后检查改过的页面、菜单及窄窗口布局，再提交 GitHub 拉取请求。

开发时，普通文案使用 `t.Get("Area.Key")`，含占位符的文案使用 `t.Format("Area.Key", value)`。新增资源键先写入英文源文件，键名应简洁并反映语境。文案随项目类型或数量变化时，请提供完整句子，或为单数和复数分别建立资源键。

应用的语言目录参考 [Tonarink](https://github.com/kusutori/Tonarink/tree/main/src/Tonarink.App/Strings)。
