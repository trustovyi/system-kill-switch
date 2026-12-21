package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"
)

func TestWithoutWMIC(t *testing.T) {
	out, err := exec.Command("reg.exe", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
	fields := strings.Fields(string(out))
	if err != nil || len(fields) == 0 {
		t.Fatal("legacy lookup failed")
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := exec.LookPath("wmic"); err == nil {
		t.Fatal("wmic visible")
	}
	old := fields[len(fields)-1]
	sum := sha256.Sum256([]byte("vpnlock-hwid:" + old))
	if guid() != old || ID() != hex.EncodeToString(sum[:16]) {
		t.Fatal("registry identity mismatch")
	}
}
