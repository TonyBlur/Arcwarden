# Localization

To translate online, sign in to the [Bytewarden Crowdin project](https://crowdin.com/project/bytewarden), select a target language, and open the app resource file to suggest translations. The [Crowdin translator guide](https://support.crowdin.com/for-translators/) explains how to use the editor.

Bytewarden stores Windows interface text in [English](../src/Bytewarden/Strings/en-US/App.resw) and [Simplified Chinese](../src/Bytewarden/Strings/zh-CN/App.resw) resource files. English is the source and fallback for untranslated strings. Each language is packaged with the application.

## Edit language files through GitHub

1. Edit the `<value>` elements in the target language's `App.resw` and keep the `<data name="…">` keys stable. The English source contains comments where placeholders need context.
2. For a new language, add `src/Bytewarden/Strings/<locale>/App.resw` using a canonical Windows culture tag such as `fr-FR`. A file can start with a subset of the English keys. The language appears under **Settings → Display language** by its native name after rebuilding.
3. Keep the same numbered placeholders and format specifiers. For example, a translation may move `{0:N0}` within a sentence. Encode XML characters such as `&` as `&amp;` and preserve meaningful spacing and line breaks.
4. Run `powershell -NoProfile -File scripts/Test-Localization.ps1` from the repository root. Build the app and check the changed screens and menus at a narrow window width before opening a GitHub pull request.

Developers can use `t.Get("Area.Key")` for labels and `t.Format("Area.Key", value)` for formatted text. Add new keys to the English catalog. Use a short name that describes the meaning and context. When wording changes with item type or count, use a complete resource string or separate singular and plural keys.

The per-language RESW layout follows [Tonarink](https://github.com/kusutori/Tonarink/tree/main/src/Tonarink.App/Strings).


## Crowdin synchronization

The root [crowdin.yml](../crowdin.yml) maps the English source file to the translated resource files. The [Crowdin GitHub Actions workflow](../.github/workflows/crowdin.yml) reads that configuration to upload source strings, download approved translations and propose updates.

Maintainers can create a file-based Crowdin project with English as the source and Chinese Simplified as a target. Store a Crowdin token limited to that project in the `CROWDIN_PERSONAL_TOKEN` repository secret. Grant the token read access to **Projects (Settings)** and read/write access to **Source files & strings** and **Translations**. The workflow looks up the `bytewarden` project by default. For a different project address, set the GitHub Actions variable `CROWDIN_PROJECT_ID` to the numeric ID.

Run the **Crowdin** workflow on `main`. For the first run, select **Import the reviewed zh-CN catalog on first setup**. This uploads the English source and imports the existing approved Simplified Chinese translations. Run again with the option off to upload any English source updates and propose approved translations for review. Add additional target languages in Crowdin as needed.

GitHub can block the workflow token from opening a pull request. In that case the workflow summary links to the validated translation branch so a maintainer can open the pull request.
