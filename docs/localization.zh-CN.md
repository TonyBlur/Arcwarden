# 本地化

要在线贡献翻译，请登录 [Bytewarden 的 Crowdin 项目](https://crowdin.com/project/bytewarden)，选择目标语言，打开应用资源文件并提交译文。编辑器的用法见 [Crowdin 译者指南](https://support.crowdin.com/for-translators/)。

Bytewarden 将 Windows 界面文案集中在[英文](../src/Bytewarden/Strings/en-US/App.resw)和[简体中文](../src/Bytewarden/Strings/zh-CN/App.resw)资源中。英文是源文案，也是缺少翻译时的回退语言。语言资源随应用打包。

## 通过 GitHub 编辑语言文件

1. 翻译目标语言文件中的 `<value>`，保留 `<data name="…">` 的资源键。英文源文件中的注释说明了占位符含义。
2. 新增语言时，建立 `src/Bytewarden/Strings/<locale>/App.resw`，目录名使用标准 Windows 语言标签，例如 `ja-JP`。可以先翻译一部分。重新构建后，该语言会以其本名出现在「设置 → 显示语言」。
3. 保留占位符及格式，例如 `{0:N0}` 可以调整位置，但要保留编号和格式。XML 特殊字符要转义，例如将 `&` 写成 `&amp;`。
4. 在仓库根目录运行 `powershell -NoProfile -File scripts/Test-Localization.ps1`，构建后检查改过的页面、菜单及窄窗口布局，再提交 GitHub 拉取请求。

开发时，普通文案使用 `t.Get("Area.Key")`，含占位符的文案使用 `t.Format("Area.Key", value)`。新增资源键先写入英文源文件，键名应简洁并反映语境。文案随项目类型或数量变化时，请提供完整句子，或为单数和复数分别建立资源键。

应用的语言目录参考 [Tonarink](https://github.com/kusutori/Tonarink/tree/main/src/Tonarink.App/Strings)。


## Crowdin 同步

仓库根目录的 [crowdin.yml](../crowdin.yml) 定义英文源文件及各语言译文的路径。[Crowdin GitHub Actions 工作流](../.github/workflows/crowdin.yml) 读取这份配置，上传源文案、下载已审核的译文，并提交更新供审查。

维护者可以创建文件型 Crowdin 项目，选择英语为源语言、简体中文为目标语言。把限定到此项目的令牌存到 GitHub Actions 仓库密钥 `CROWDIN_PERSONAL_TOKEN`。令牌需要 **Projects (Settings)** 只读权限，以及 **Source files & strings** 和 **Translations** 读写权限。工作流默认按短名 `bytewarden` 查找项目。如果项目地址不同，可以在仓库变量 `CROWDIN_PROJECT_ID` 中指定数字 ID。

在 `main` 上手动运行 **Crowdin** 工作流。首次运行勾选 **Import the reviewed zh-CN catalog on first setup**，上传英文源文案并导入已审核的简体中文。此后取消勾选，工作流会更新英文源文案，并将 Crowdin 上已批准的译文提交审查。需要支持更多语言时，在 Crowdin 中添加目标语言即可。

如果 GitHub 禁止工作流令牌创建拉取请求，工作流摘要会提供已验证的翻译分支链接，维护者可以从那里创建拉取请求。
