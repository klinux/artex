package egressfw

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// NFT is the nft binary Apply runs. Tests may point it elsewhere.
var NFT = "nft"

// Apply runs script as one nft transaction (nft -f -): it commits whole or
// not at all. check runs it with -c, which validates against the kernel
// without committing.
func Apply(ctx context.Context, script string, check bool) error {
	args := []string{"-f", "-"}
	if check {
		args = append([]string{"-c"}, args...)
	}
	cmd := exec.CommandContext(ctx, NFT, args...)
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}
