package main

import (
	"net/url"

	"fyne.io/fyne/v2/dialog"
	"github.com/trustovyi/system-kill-switch/internal/update"
)

const (
	installerURL  = update.Base + "/download/windows/System-Kill-Switch-Setup.exe"
	installerText = "Теперь программа ставится установщиком: скачайте один файл и запустите его.\nКлюч, настройки и включённая защита сохранятся."
	installerHint = "Чтобы включить защиту, установите программу: скачайте установщик."
)

// startedFromArchive: a Windows copy outside Program Files, whole or with the second file missing.
func startedFromArchive(goos, exe, progDir string) bool {
	return goos == "windows" && exe != "" && progDir != "" && !isWinAppInProgramDir(exe, progDir)
}

// missingCoreText: on Windows the only way to install is the installer, elsewhere the archive has both files.
func missingCoreText(goos string) string {
	if goos == "windows" {
		return "Не хватает файла программы.\nСкачайте установщик и установите её заново"
	}
	return "Распакуйте архив полностью и запустите из папки"
}

func (u *ui) archiveCopy() bool { return u.fromArchive != nil && u.fromArchive() }

func (u *ui) offerInstaller() {
	d := dialog.NewConfirm("Установите System Kill Switch", installerText, func(ok bool) {
		if !ok {
			return
		}
		link, err := url.Parse(installerURL)
		if err == nil {
			err = u.app.OpenURL(link)
		}
		if err != nil {
			dialog.ShowInformation("Не удалось открыть браузер", "Скачайте установщик по ссылке:\n"+installerURL, u.win)
		}
	}, u.win)
	d.SetConfirmText("Скачать")
	d.SetDismissText("Позже")
	d.Show()
}
