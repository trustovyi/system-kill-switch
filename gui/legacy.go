package main

import (
	"os"
	"path/filepath"
	"runtime"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"github.com/trustovyi/system-kill-switch/gui/license"
	"github.com/trustovyi/system-kill-switch/internal/boot"
)

func legacySystemConfigDir() string {
	switch runtime.GOOS {
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "vpnlock")
	case "darwin":
		return "/Library/Application Support/vpnlock"
	default:
		return "/etc/vpnlock"
	}
}

func readLegacyStatus() Status {
	return readStatusFile(filepath.Join(legacySystemConfigDir(), "status.json"), boot.Start())
}

// startLegacyMigrationPrompt detects an active legacy vpnlock installation on first run
// and offers a zero-gap migration onto System Kill Switch while preserving license binding.
func (u *ui) startLegacyMigrationPrompt() {
	if u.running() || u.archiveCopy() {
		return // from the archive the installer is offered first
	}
	legacy := readLegacyStatus()
	if legacy.unreadable || (!legacy.Active && !legacy.Enabled) {
		return
	}
	go func() {
		time.Sleep(350 * time.Millisecond)
		fyne.Do(func() {
			if u.busy || u.running() {
				return
			}
			view := u.session.View()
			if view.Account.Status != license.Active {
				return
			}
			d := dialog.NewConfirm(
				"Перенести защиту с vpnlock?",
				"Найдена установленная версия vpnlock с активной защитой.\nПеренести защиту на System Kill Switch и удалить старый vpnlock?\nЗащита не прервётся, привязка компьютера сохранится.",
				func(ok bool) {
					if !ok {
						return
					}
					if mustMove() {
						u.offerMoveFromUI()
						return
					}
					cfg, err := settings(u.session.View())
					if err != nil {
						u.coreError = err.Error()
						u.render()
						return
					}
					u.runCore("Переношу защиту…", cfg.args("migrate-legacy")...)
				},
				u.win,
			)
			d.SetConfirmText("Перенести")
			d.SetDismissText("Позже")
			d.Show()
		})
	}()
}
