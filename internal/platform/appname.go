package platform

import (
	"path/filepath"
	"strings"
	"unicode"
)

// knownProcessNames maps common executable names (lowercase) to clean human-readable names.
// This overrides messy, abbreviated, or inconsistent Windows PE metadata.
var knownProcessNames = map[string]string{
	// Browsers
	"chrome.exe":        "Google Chrome",
	"google-chrome":     "Google Chrome",
	"chromium.exe":      "Chromium",
	"msedge.exe":        "Microsoft Edge",
	"microsoft-edge":    "Microsoft Edge",
	"brave.exe":         "Brave",
	"firefox.exe":       "Mozilla Firefox",
	"opera.exe":         "Opera",
	"vivaldi.exe":       "Vivaldi",
	"arc.exe":           "Arc",
	"zen.exe":           "Zen Browser",
	"waterfox.exe":      "Waterfox",
	"librewolf.exe":     "LibreWolf",
	"tor.exe":           "Tor Browser",

	// Editors & Developer Tools
	"code.exe":            "Visual Studio Code",
	"code - insiders.exe": "VS Code Insiders",
	"cursor.exe":          "Cursor",
	"windsurf.exe":        "Windsurf",
	"antigravity.exe":     "Antigravity",
	"devenv.exe":          "Visual Studio",
	"windowsterminal.exe": "Windows Terminal",
	"wt.exe":              "Windows Terminal",
	"cmd.exe":             "Command Prompt",
	"powershell.exe":      "Windows PowerShell",
	"pwsh.exe":            "PowerShell",
	"notepad.exe":         "Notepad",
	"notepad++.exe":       "Notepad++",
	"sublime_text.exe":    "Sublime Text",
	"idea64.exe":          "IntelliJ IDEA",
	"pycharm64.exe":       "PyCharm",
	"goland64.exe":        "GoLand",
	"webstorm64.exe":      "WebStorm",
	"rider64.exe":         "Rider",
	"clion64.exe":         "CLion",
	"phpstorm64.exe":      "PhpStorm",
	"datagrip64.exe":      "DataGrip",
	"studio64.exe":        "Android Studio",
	"postman.exe":         "Postman",
	"docker desktop.exe":  "Docker Desktop",
	"githubdesktop.exe":   "GitHub Desktop",
	"git-bash.exe":        "Git Bash",

	// Communication & Social
	"discord.exe":       "Discord",
	"discordptb.exe":    "Discord PTB",
	"discordcanary.exe": "Discord Canary",
	"slack.exe":         "Slack",
	"teams.exe":         "Microsoft Teams",
	"ms-teams.exe":      "Microsoft Teams",
	"zoom.exe":          "Zoom",
	"telegram.exe":      "Telegram",
	"whatsapp.exe":      "WhatsApp",
	"signal.exe":        "Signal",
	"skype.exe":         "Skype",
	"viber.exe":         "Viber",

	// Office & Productivity
	"winword.exe":  "Microsoft Word",
	"excel.exe":    "Microsoft Excel",
	"powerpnt.exe": "Microsoft PowerPoint",
	"outlook.exe":  "Microsoft Outlook",
	"olk.exe":      "Microsoft Outlook",
	"onenote.exe":  "Microsoft OneNote",
	"mspub.exe":    "Microsoft Publisher",
	"msaccess.exe": "Microsoft Access",
	"notion.exe":   "Notion",
	"obsidian.exe": "Obsidian",
	"acrobat.exe":  "Adobe Acrobat",
	"acrord32.exe": "Adobe Acrobat Reader",
	"figma.exe":    "Figma",

	// Media & Creative
	"spotify.exe":            "Spotify",
	"vlc.exe":                "VLC Media Player",
	"obs64.exe":              "OBS Studio",
	"obs32.exe":              "OBS Studio",
	"photoshop.exe":          "Adobe Photoshop",
	"illustrator.exe":        "Adobe Illustrator",
	"adobe premiere pro.exe": "Adobe Premiere Pro",
	"afterfx.exe":            "Adobe After Effects",
	"blender.exe":            "Blender",
	"audacity.exe":           "Audacity",
	"paintdotnet.exe":        "paint.net",
	"mspaint.exe":            "Paint",
	"capcut.exe":             "CapCut",
	"gimp-2.10.exe":          "GIMP",
	"gimp-3.0.exe":           "GIMP",
	"itunes.exe":             "iTunes",
	"applemusic.exe":         "Apple Music",

	// Games & Launchers
	"robloxplayerbeta.exe":            "Roblox",
	"robloxplayerlauncher.exe":        "Roblox",
	"robloxstudiobeta.exe":            "Roblox Studio",
	"minecraft.windows.exe":           "Minecraft",
	"minecraftlauncher.exe":           "Minecraft Launcher",
	"steam.exe":                       "Steam",
	"steamwebhelper.exe":              "Steam",
	"epicgameslauncher.exe":           "Epic Games Launcher",
	"battle.net.exe":                  "Battle.net",
	"riotclientux.exe":                "Riot Client",
	"riotclientservices.exe":          "Riot Client",
	"league of legends.exe":           "League of Legends",
	"leagueclientux.exe":              "League of Legends",
	"valorant-win64-shipping.exe":     "VALORANT",
	"fortniteclient-win64-shipping.exe": "Fortnite",
	"cs2.exe":                         "Counter-Strike 2",
	"dota2.exe":                       "Dota 2",
	"gta5.exe":                        "Grand Theft Auto V",
	"overwatch.exe":                   "Overwatch",
	"rocketleague.exe":                "Rocket League",
	"genshinimpact.exe":               "Genshin Impact",
	"terraria.exe":                    "Terraria",
	"tmodloader.exe":                  "tModLoader",
	"stardew valley.exe":              "Stardew Valley",
	"playnite.desktopapp.exe":         "Playnite",
	"prismlauncher.exe":               "Prism Launcher",
	"curseforge.exe":                  "CurseForge",
	"modrinth app.exe":                "Modrinth App",

	// Windows System & Built-in Apps
	"lockapp.exe":                 "Windows Lock Screen",
	"searchhost.exe":              "Windows Search",
	"searchapp.exe":               "Windows Search",
	"searchui.exe":                "Windows Search",
	"shellexperiencehost.exe":     "Windows Shell",
	"startmenuexperiencehost.exe": "Start Menu",
	"taskmgr.exe":                 "Task Manager",
	"snippingtool.exe":            "Snipping Tool",
	"screenclippinghost.exe":      "Snipping Tool",
	"systemsettings.exe":          "Settings",
	"calc.exe":                    "Calculator",
	"calculatorapp.exe":           "Calculator",
	"photos.exe":                  "Photos",
	"microsoft.photos.exe":        "Photos",
	"winstore.app.exe":            "Microsoft Store",
	"7zfm.exe":                    "7-Zip",
	"winrar.exe":                  "WinRAR",
	"regedit.exe":                 "Registry Editor",
	"control.exe":                 "Control Panel",
	"mstsc.exe":                   "Remote Desktop",
	"mmc.exe":                     "Management Console",
	"msiexec.exe":                 "Windows Installer",
	"screenlog-gui.exe":           "ScreenLog",
}

// runtimeHosts are generic runtime executables whose own name/metadata does not reflect
// the actual user-facing application (e.g. Minecraft runs inside javaw.exe).
var runtimeHosts = map[string]string{
	"java.exe":     "Java Application",
	"javaw.exe":    "Java Application",
	"python.exe":   "Python",
	"pythonw.exe":  "Python",
	"node.exe":     "Node.js",
	"electron.exe": "Electron App",
	"dotnet.exe":   ".NET Application",
	"ruby.exe":     "Ruby",
	"perl.exe":     "Perl",
	"php.exe":      "PHP",
}

type titleKeywordRule struct {
	needle string
	name   string
}

var runtimeTitleRules = []titleKeywordRule{
	{needle: "minecraft", name: "Minecraft"},
	{needle: "lunar client", name: "Minecraft"},
	{needle: "badlion", name: "Minecraft"},
	{needle: "feather client", name: "Minecraft"},
	{needle: "tlauncher", name: "TLauncher"},
	{needle: "prism launcher", name: "Prism Launcher"},
	{needle: "modrinth", name: "Modrinth App"},
	{needle: "curseforge", name: "CurseForge"},
	{needle: "runelite", name: "RuneLite"},
	{needle: "osbuddy", name: "OSBuddy"},
	{needle: "ghidra", name: "Ghidra"},
	{needle: "burp suite", name: "Burp Suite"},
	{needle: "dbeaver", name: "DBeaver"},
	{needle: "intellij idea", name: "IntelliJ IDEA"},
	{needle: "pycharm", name: "PyCharm"},
	{needle: "webstorm", name: "WebStorm"},
	{needle: "goland", name: "GoLand"},
	{needle: "android studio", name: "Android Studio"},
	{needle: "netbeans", name: "Apache NetBeans"},
	{needle: "eclipse", name: "Eclipse"},
	{needle: "processing", name: "Processing"},
	{needle: "jdownloader", name: "JDownloader"},
	{needle: "jupyter", name: "Jupyter"},
}

var genericDescriptions = map[string]bool{
	"application":               true,
	"executable":                true,
	"bootstrap":                 true,
	"bootstrappackagedgame":     true,
	"unrealgame":                true,
	"ue4game":                   true,
	"ue5game":                   true,
	"unreal engine":             true,
	"unityplayer":               true,
	"electron":                  true,
	"java(tm) platform se binary": true,
	"openjdk platform binary":   true,
	"todo: <file description>":  true,
	"host process for windows services": true,
}

// ResolveAppName turns raw process/path/window metadata into a clear, human-readable
// application name (e.g. javaw.exe + "Minecraft 1.21.4" -> "Minecraft", msedge.exe -> "Microsoft Edge").
func ResolveAppName(processName, execPath, windowTitle string) string {
	rawProc := strings.TrimSpace(processName)
	if rawProc == "" {
		return ""
	}
	procLower := strings.ToLower(rawProc)
	if procLower == "idle" {
		return "Idle"
	}

	// 1. Explorer distinguishes the Desktop itself from File Explorer windows.
	if procLower == "explorer.exe" {
		t := strings.TrimSpace(windowTitle)
		if t == "" || strings.EqualFold(t, "Program Manager") || strings.EqualFold(t, "Task Switching") {
			return "Windows Desktop"
		}
		return "File Explorer"
	}

	// 2. UWP host fallback (when child-window unwrapping wasn't possible or for historical rows).
	if procLower == "applicationframehost.exe" {
		if name := cleanTitleForApp(windowTitle); name != "" {
			return name
		}
		return "Windows App"
	}

	// 3. Runtime host processes (javaw.exe, python.exe, electron.exe, etc.):
	//    infer the real software from window title and launcher/game install path.
	if fallbackRuntime, isRuntime := runtimeHosts[procLower]; isRuntime {
		if name := resolveRuntimeAppName(windowTitle, execPath); name != "" {
			return name
		}
		return fallbackRuntime
	}

	// 4. Known curated overrides for popular apps/browsers/games/system tools.
	if friendly, ok := knownProcessNames[procLower]; ok {
		return friendly
	}

	// 5. Game launcher install folder (Steam, Epic Games, GOG, Riot, Xbox, Ubisoft, EA):
	//    automatically names thousands of games even if their .exe is "Game-Win64-Shipping.exe".
	if gameName := extractGameNameFromPath(execPath); gameName != "" {
		return gameName
	}

	// 6. Windows PE version resource (FileDescription / ProductName), cached per executable path.
	if execPath != "" {
		if desc := cleanVersionDescription(readExecutableDisplayName(execPath), procLower); desc != "" {
			return desc
		}
	}

	// 7. Humanized executable filename fallback.
	return humanizeProcessName(rawProc)
}

func resolveRuntimeAppName(windowTitle, execPath string) string {
	lowerTitle := strings.ToLower(strings.TrimSpace(windowTitle))
	for _, rule := range runtimeTitleRules {
		if strings.Contains(lowerTitle, rule.needle) {
			return rule.name
		}
	}

	// Check launcher / runtime path clues (e.g. Minecraft's bundled JRE under .minecraft / PrismLauncher / CurseForge).
	lowerPath := strings.ToLower(strings.ReplaceAll(execPath, "/", `\`))
	if strings.Contains(lowerPath, `\minecraft`) ||
		strings.Contains(lowerPath, `\.minecraft\`) ||
		strings.Contains(lowerPath, `\prismlauncher\`) ||
		strings.Contains(lowerPath, `\multimc\`) ||
		strings.Contains(lowerPath, `\atlauncher\`) ||
		strings.Contains(lowerPath, `\tlauncher\`) ||
		strings.Contains(lowerPath, `\curseforge\minecraft\`) ||
		strings.Contains(lowerPath, `\modrinthapp\`) ||
		strings.Contains(lowerPath, `\lunarclient\`) {
		return "Minecraft"
	}

	if gameName := extractGameNameFromPath(execPath); gameName != "" {
		return gameName
	}

	// Generic title extraction for other Java/Python/Electron desktop apps.
	if cleaned := cleanTitleForApp(windowTitle); cleaned != "" {
		return cleaned
	}
	return ""
}

var gameLibraryMarkers = []string{
	`\steamapps\common\`,
	`\epic games\`,
	`\gog galaxy\games\`,
	`\riot games\`,
	`\xboxgames\`,
	`\ubisoft game launcher\games\`,
	`\ea games\`,
	`\origin games\`,
}

var ignoredGameFolders = map[string]bool{
	"steamworks shared":          true,
	"steam controller configs":   true,
	"directx":                    true,
	"launcher":                   true,
	"redist":                     true,
	"_commonredist":              true,
}

func extractGameNameFromPath(execPath string) string {
	if execPath == "" {
		return ""
	}
	norm := strings.ReplaceAll(execPath, "/", `\`)
	lower := strings.ToLower(norm)
	for _, marker := range gameLibraryMarkers {
		idx := strings.Index(lower, marker)
		if idx < 0 {
			continue
		}
		rest := norm[idx+len(marker):]
		seg := rest
		if sep := strings.IndexByte(rest, '\\'); sep >= 0 {
			seg = rest[:sep]
		}
		seg = strings.TrimSpace(seg)
		if seg == "" || ignoredGameFolders[strings.ToLower(seg)] {
			continue
		}
		return seg
	}
	return ""
}

func cleanTitleForApp(title string) string {
	t := strings.TrimSpace(title)
	if t == "" {
		return ""
	}
	// Strip subtitle after common separators ("AppName 1.2 - Multiplayer" -> "AppName 1.2").
	for _, sep := range []string{" — ", " - ", " | "} {
		if idx := strings.Index(t, sep); idx > 0 {
			t = strings.TrimSpace(t[:idx])
		}
	}
	t = strings.TrimRight(t, "* ")

	// Strip trailing version numbers (e.g. "Minecraft 1.21.4", "App v2.3.1").
	fields := strings.Fields(t)
	for len(fields) > 1 && looksLikeVersionToken(fields[len(fields)-1]) {
		fields = fields[:len(fields)-1]
	}
	t = strings.TrimSpace(strings.Join(fields, " "))

	runes := []rune(t)
	if len(runes) > 40 {
		t = strings.TrimSpace(string(runes[:40]))
	}
	return t
}

func looksLikeVersionToken(tok string) bool {
	s := strings.Trim(strings.ToLower(tok), "()[]*v")
	if s == "" {
		return false
	}
	if s == "64-bit" || s == "32-bit" || s == "x64" || s == "x86" || s == "beta" || s == "alpha" || s == "snapshot" {
		return true
	}
	hasDigit := false
	for _, r := range s {
		if unicode.IsDigit(r) {
			hasDigit = true
		} else if r != '.' && r != '-' && r != '_' {
			return false
		}
	}
	return hasDigit && strings.ContainsRune(s, '.')
}

func cleanVersionDescription(desc, procLower string) string {
	d := strings.TrimSpace(desc)
	if d == "" {
		return ""
	}
	lower := strings.ToLower(d)
	if genericDescriptions[lower] {
		return ""
	}
	// Ignore descriptions that are just the raw executable filename.
	if lower == procLower || lower+".exe" == procLower {
		return ""
	}
	// Trim boilerplate suffixes.
	for _, suf := range []string{" Application", " Executable", ".exe", ".EXE"} {
		if len(d) > len(suf)+2 && strings.HasSuffix(d, suf) {
			d = strings.TrimSpace(d[:len(d)-len(suf)])
		}
	}
	if genericDescriptions[strings.ToLower(d)] {
		return ""
	}
	return d
}

// humanizeProcessName converts a raw executable name like "MyCoolApp-Win64-Shipping.exe"
// into a readable display name like "My Cool App".
func humanizeProcessName(processName string) string {
	base := filepath.Base(strings.TrimSpace(processName))
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".exe") {
		base = base[:len(base)-4]
	}

	// Strip common Unreal/build architecture suffixes.
	for _, suf := range []string{
		"-Win64-Shipping", "-WinGDK-Shipping", "-Win32-Shipping",
		"_Win64_Shipping", "-Shipping", "_x64", "-x64", "_64", "-64",
	} {
		if len(base) > len(suf) && strings.EqualFold(base[len(base)-len(suf):], suf) {
			base = base[:len(base)-len(suf)]
			break
		}
	}

	base = strings.ReplaceAll(base, "_", " ")
	base = strings.ReplaceAll(base, "-", " ")

	// Split camelCase boundaries ("WindowsTerminal" -> "Windows Terminal").
	var b strings.Builder
	runes := []rune(base)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				b.WriteRune(' ')
			}
		}
		b.WriteRune(r)
	}

	words := strings.Fields(b.String())
	if len(words) == 0 {
		return strings.TrimSpace(processName)
	}
	for i, w := range words {
		if isAllLower(w) {
			wr := []rune(w)
			wr[0] = unicode.ToUpper(wr[0])
			words[i] = string(wr)
		}
	}
	return strings.Join(words, " ")
}

func isAllLower(s string) bool {
	hasLetter := false
	for _, r := range s {
		if unicode.IsLetter(r) {
			hasLetter = true
			if !unicode.IsLower(r) {
				return false
			}
		}
	}
	return hasLetter
}
