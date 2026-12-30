package platform

import "testing"

func TestResolveAppName(t *testing.T) {
	cases := []struct {
		name  string
		proc  string
		exe   string
		title string
		want  string
	}{
		{
			name:  "Minecraft via javaw title",
			proc:  "javaw.exe",
			exe:   `C:\Program Files\Java\jdk-21\bin\javaw.exe`,
			title: "Minecraft* 1.21.4 - Multiplayer (3rd-party Server)",
			want:  "Minecraft",
		},
		{
			name:  "Minecraft via bundled launcher path",
			proc:  "javaw.exe",
			exe:   `C:\Users\Alex\AppData\Local\Packages\Microsoft.4297127D64EC6\LocalCache\Local\runtime\java-runtime-delta\minecraft\bin\javaw.exe`,
			title: "",
			want:  "Minecraft",
		},
		{
			name:  "RuneLite via java title",
			proc:  "java.exe",
			exe:   `C:\Program Files\Java\bin\java.exe`,
			title: "RuneLite - PlayerOne",
			want:  "RuneLite",
		},
		{
			name:  "Custom Java desktop app title cleanup",
			proc:  "javaw.exe",
			exe:   `C:\Program Files\Java\bin\javaw.exe`,
			title: "BudgetPlanner 2.4.1 - 2026 Sheet",
			want:  "BudgetPlanner",
		},
		{
			name:  "Explorer Desktop",
			proc:  "explorer.exe",
			exe:   `C:\Windows\explorer.exe`,
			title: "Program Manager",
			want:  "Windows Desktop",
		},
		{
			name:  "Explorer Folder Window",
			proc:  "explorer.exe",
			exe:   `C:\Windows\explorer.exe`,
			title: "Downloads",
			want:  "File Explorer",
		},
		{
			name:  "Edge browser",
			proc:  "msedge.exe",
			exe:   `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			title: "GitHub - Microsoft Edge",
			want:  "Microsoft Edge",
		},
		{
			name:  "Windows Terminal",
			proc:  "WindowsTerminal.exe",
			exe:   `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe`,
			title: "Administrator: Windows PowerShell",
			want:  "Windows Terminal",
		},
		{
			name:  "UWP fallback title",
			proc:  "ApplicationFrameHost.exe",
			exe:   `C:\Windows\System32\ApplicationFrameHost.exe`,
			title: "Calculator",
			want:  "Calculator",
		},
		{
			name:  "Steam Unreal game folder extraction",
			proc:  "FactoryGame-Win64-Shipping.exe",
			exe:   `C:\Program Files (x86)\Steam\steamapps\common\Satisfactory\Engine\Binaries\Win64\FactoryGame-Win64-Shipping.exe`,
			title: "Satisfactory",
			want:  "Satisfactory",
		},
		{
			name:  "Roblox client",
			proc:  "RobloxPlayerBeta.exe",
			exe:   `C:\Users\Alex\AppData\Local\Roblox\Versions\version-123\RobloxPlayerBeta.exe`,
			title: "Roblox",
			want:  "Roblox",
		},
		{
			name:  "Humanized unknown executable",
			proc:  "MyCustomTool-Win64-Shipping.exe",
			exe:   "",
			title: "",
			want:  "My Custom Tool",
		},
		{
			name:  "Idle sentinel",
			proc:  "IDLE",
			exe:   "",
			title: "User Inactive",
			want:  "Idle",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveAppName(tc.proc, tc.exe, tc.title)
			if got != tc.want {
				t.Fatalf("ResolveAppName(%q, %q, %q) = %q, want %q", tc.proc, tc.exe, tc.title, got, tc.want)
			}
		})
	}
}
