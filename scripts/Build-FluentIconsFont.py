#!/usr/bin/env python3
"""Subsets Microsoft Fluent UI System Icons (Regular) to only the glyphs used by Arcwarden
and regenerates src/Arcwarden/Controls/AppIcons.cs.

Upstream source: https://github.com/microsoft/fluentui-system-icons (MIT License)
"""
from __future__ import annotations

import json
import pathlib
import sys
from fontTools.subset import Options, Subsetter, load_font, save_font

# Canonical Arcwarden icon catalog: C# constant name -> FluentSystemIcons-Regular glyph name.
ICONS: dict[str, str] = {
    # Navigation & Vault structure
    "Vault": "ic_fluent_vault_20_regular",
    "AllItems": "ic_fluent_text_bullet_list_20_regular",
    "Folder": "ic_fluent_folder_20_regular",
    "FolderOpen": "ic_fluent_folder_open_20_regular",
    "SharedFolder": "ic_fluent_folder_people_20_regular",
    "ItemTypes": "ic_fluent_apps_20_regular",
    "Tools": "ic_fluent_wrench_20_regular",
    "Organization": "ic_fluent_building_multiple_20_regular",
    "Collections": "ic_fluent_box_multiple_20_regular",
    "SidebarMenu": "ic_fluent_navigation_20_regular",

    # Vault item types (1..8)
    "Globe": "ic_fluent_globe_20_regular",
    "Note": "ic_fluent_note_20_regular",
    "Card": "ic_fluent_payment_20_regular",
    "Identity": "ic_fluent_contact_card_20_regular",
    "Key": "ic_fluent_key_20_regular",
    "Bank": "ic_fluent_building_bank_20_regular",
    "DriverLicense": "ic_fluent_vehicle_car_20_regular",
    "Passport": "ic_fluent_book_globe_20_regular",

    # Core actions
    "Add": "ic_fluent_add_20_regular",
    "Edit": "ic_fluent_edit_20_regular",
    "Delete": "ic_fluent_delete_20_regular",
    "Save": "ic_fluent_save_20_regular",
    "Copy": "ic_fluent_copy_20_regular",
    "Paste": "ic_fluent_clipboard_paste_20_regular",
    "Dismiss": "ic_fluent_dismiss_20_regular",
    "MoreHorizontal": "ic_fluent_more_horizontal_20_regular",
    "Search": "ic_fluent_search_20_regular",
    "Sync": "ic_fluent_arrow_sync_20_regular",
    "Refresh": "ic_fluent_arrow_clockwise_20_regular",
    "Restore": "ic_fluent_arrow_counterclockwise_20_regular",
    "Back": "ic_fluent_arrow_left_20_regular",
    "Share": "ic_fluent_share_20_regular",
    "Send": "ic_fluent_send_20_regular",
    "Attach": "ic_fluent_attach_20_regular",
    "Download": "ic_fluent_arrow_download_20_regular",
    "Upload": "ic_fluent_arrow_upload_20_regular",
    "Import": "ic_fluent_arrow_import_20_regular",
    "Export": "ic_fluent_arrow_export_20_regular",
    "OpenExternal": "ic_fluent_open_20_regular",
    "PopoutWindow": "ic_fluent_window_new_20_regular",
    "Archive": "ic_fluent_archive_20_regular",
    "Exit": "ic_fluent_arrow_exit_20_regular",
    "MoveFolder": "ic_fluent_folder_arrow_right_20_regular",

    # Security, Auth & Status
    "Lock": "ic_fluent_lock_closed_20_regular",
    "Unlock": "ic_fluent_lock_open_20_regular",
    "Shield": "ic_fluent_shield_20_regular",
    "ShieldLock": "ic_fluent_shield_lock_20_regular",
    "ShieldError": "ic_fluent_shield_error_20_regular",
    "KeyMultiple": "ic_fluent_key_multiple_20_regular",
    "KeyReset": "ic_fluent_key_reset_20_regular",
    "Passkey": "ic_fluent_person_passkey_20_regular",
    "Fingerprint": "ic_fluent_fingerprint_20_regular",
    "PinPad": "ic_fluent_dialpad_20_regular",
    "Warning": "ic_fluent_warning_20_regular",
    "ErrorCircle": "ic_fluent_error_circle_20_regular",
    "Checkmark": "ic_fluent_checkmark_20_regular",
    "CheckmarkCircle": "ic_fluent_checkmark_circle_20_regular",
    "Info": "ic_fluent_info_20_regular",
    "Offline": "ic_fluent_cloud_off_20_regular",
    "WifiOff": "ic_fluent_wifi_off_20_regular",

    # Visibility, Favorites, Pinning & Selection
    "Eye": "ic_fluent_eye_20_regular",
    "EyeOff": "ic_fluent_eye_off_20_regular",
    "Star": "ic_fluent_star_20_regular",
    "StarOff": "ic_fluent_star_off_20_regular",
    "Pin": "ic_fluent_pin_20_regular",
    "PinOff": "ic_fluent_pin_off_20_regular",
    "SelectAll": "ic_fluent_select_all_on_20_regular",
    "InvertSelection": "ic_fluent_arrow_swap_20_regular",
    "Reorder": "ic_fluent_re_order_dots_vertical_20_regular",

    # Sorting, Dates & Time
    "Sort": "ic_fluent_arrow_sort_20_regular",
    "SortName": "ic_fluent_text_sort_ascending_20_regular",
    "ArrowUp": "ic_fluent_arrow_up_20_regular",
    "ArrowDown": "ic_fluent_arrow_down_20_regular",
    "ChevronRight": "ic_fluent_chevron_right_20_regular",
    "ChevronDown": "ic_fluent_chevron_down_20_regular",
    "Clock": "ic_fluent_clock_20_regular",
    "Calendar": "ic_fluent_calendar_20_regular",
    "History": "ic_fluent_history_20_regular",
    "Timer": "ic_fluent_timer_20_regular",
    "Stopwatch": "ic_fluent_clock_alarm_20_regular",

    # People, Devices, Tools & Settings
    "Person": "ic_fluent_person_20_regular",
    "Mail": "ic_fluent_mail_20_regular",
    "Phone": "ic_fluent_phone_20_regular",
    "Desktop": "ic_fluent_desktop_20_regular",
    "Devices": "ic_fluent_phone_desktop_20_regular",
    "Console": "ic_fluent_window_console_20_regular",
    "QrCode": "ic_fluent_qr_code_20_regular",
    "DocumentText": "ic_fluent_document_text_20_regular",
    "Settings": "ic_fluent_settings_20_regular",
    "Power": "ic_fluent_power_20_regular",
    "TrayIcon": "ic_fluent_dock_row_20_regular",
    "Language": "ic_fluent_local_language_20_regular",
    "Palette": "ic_fluent_color_20_regular",
    "Theme": "ic_fluent_dark_theme_20_regular",
    "Layers": "ic_fluent_layer_20_regular",
    "ZoomIn": "ic_fluent_zoom_in_20_regular",
    "Camera": "ic_fluent_camera_20_regular",
    "Minimize": "ic_fluent_arrow_minimize_20_regular",
    "Link": "ic_fluent_link_20_regular",
    "Flash": "ic_fluent_flash_20_regular",
    "CommandShortcut": "ic_fluent_search_sparkle_20_regular",
    "Keyboard": "ic_fluent_keyboard_20_regular",

    # Keycap glyphs
    "KeyShift": "ic_fluent_keyboard_shift_20_regular",
    "KeyReturn": "ic_fluent_arrow_enter_left_20_regular",
}


def csharp_escape(codepoint: int) -> str:
    if codepoint <= 0xFFFF:
        return f"\\u{codepoint:04X}"
    return f"\\U{codepoint:08X}"


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: Build-FluentIconsFont.py <FluentSystemIcons-Regular.ttf> <FluentSystemIcons-Regular.json>", file=sys.stderr)
        return 2

    src_ttf = pathlib.Path(sys.argv[1])
    src_json = pathlib.Path(sys.argv[2])
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    out_ttf = repo_root / "src" / "Arcwarden" / "Assets" / "Fonts" / "FluentSystemIcons-Regular.ttf"
    out_cs = repo_root / "src" / "Arcwarden" / "Controls" / "AppIcons.cs"

    with src_json.open("r", encoding="utf-8") as handle:
        glyph_map: dict[str, int] = json.load(handle)

    missing = [f"{name} -> {glyph}" for name, glyph in ICONS.items() if glyph not in glyph_map]
    if missing:
        print("Missing Fluent UI System Icons:", *missing, sep="\n  ", file=sys.stderr)
        return 1

    codepoints = {glyph_map[glyph] for glyph in ICONS.values()}

    options = Options()
    options.name_IDs = ["*"]
    options.name_legacy = True
    options.name_languages = ["*"]
    options.notdef_outline = True
    options.drop_tables = ["DSIG"]

    font = load_font(str(src_ttf), options)
    subsetter = Subsetter(options=options)
    subsetter.populate(unicodes=sorted(codepoints))
    subsetter.subset(font)

    # Normalize vertical/horizontal metrics and optically scale glyphs (~+20% effective size)
    # to match Segoe Fluent Icons' 1.0em optical fill while staying cleanly inside [4..496] of 500 UPM.
    upm = font["head"].unitsPerEm
    glyf = font["glyf"]
    hmtx = font["hmtx"]
    pad = 4.0
    target_box = upm - 2.0 * pad
    scale = 1.12
    for gname in font.getGlyphOrder():
        if gname == ".notdef":
            continue
        glyph = glyf[gname]
        if glyph.numberOfContours <= 0:
            continue
        glyph.recalcBounds(glyf)
        w = glyph.xMax - glyph.xMin
        h = glyph.yMax - glyph.yMin
        if w <= 0 or h <= 0:
            continue
        s = min(scale, target_box / w, target_box / h)
        cx = (glyph.xMin + glyph.xMax) / 2.0
        cy = (glyph.yMin + glyph.yMax) / 2.0
        half = upm / 2.0
        coords = glyph.coordinates
        for i in range(len(coords)):
            x, y = coords[i]
            nx = int(round((x - cx) * s + half))
            ny = int(round((y - cy) * s + half))
            coords[i] = (nx, ny)
        glyph.recalcBounds(glyf)
        hmtx[gname] = (upm, glyph.xMin)

    font["hhea"].ascent = upm
    font["hhea"].descent = 0
    font["hhea"].lineGap = 0
    font["OS/2"].sTypoAscender = upm
    font["OS/2"].sTypoDescender = 0
    font["OS/2"].sTypoLineGap = 0
    font["OS/2"].usWinAscent = upm
    font["OS/2"].usWinDescent = 0

    out_ttf.parent.mkdir(parents=True, exist_ok=True)
    save_font(font, str(out_ttf), options)

    # Verify every single codepoint is present in the subsetted TTF cmap.
    verify = load_font(str(out_ttf), Options())
    cmap = verify.getBestCmap()
    missing_in_ttf = [f"{name} (U+{glyph_map[glyph]:X})" for name, glyph in ICONS.items() if glyph_map[glyph] not in cmap]
    if missing_in_ttf:
        print("Missing from subsetted TTF:", *missing_in_ttf, sep="\n  ", file=sys.stderr)
        return 1

    lines = [
        "// Auto-generated by scripts/Build-FluentIconsFont.py from microsoft/fluentui-system-icons (MIT License).",
        "namespace Arcwarden;",
        "",
        "internal static class AppIcons",
        "{",
        '    public const string FontAssetRelativePath = "Assets/Fonts/FluentSystemIcons-Regular.ttf";',
        '    public const string Family = "ms-appx:///Assets/Fonts/FluentSystemIcons-Regular.ttf#FluentSystemIcons-Regular";',
        "",
    ]
    for name, glyph in ICONS.items():
        cp = glyph_map[glyph]
        lines.append(f'    public const string {name} = "{csharp_escape(cp)}"; // {glyph} (U+{cp:X})')
    lines.append("}")
    lines.append("")

    out_cs.write_text("\n".join(lines), encoding="utf-8")
    print(f"Generated {out_ttf.name} ({out_ttf.stat().st_size:,} bytes, {len(codepoints)} unique glyphs) and {out_cs.name} ({len(ICONS)} constants).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
